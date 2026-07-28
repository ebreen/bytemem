from __future__ import annotations

import hashlib
import fcntl
import json
import math
import os
import re
import sqlite3
import stat
import struct
import threading
import time
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

_SCHEMA_VERSION = 3
_SHADOW_PROCESS_GUARD = threading.Lock()
_SHADOW_PROCESS_LOCKS: dict[str, threading.RLock] = {}
_SHADOW_DEPTH = threading.local()
_VALID_TARGETS = frozenset({"memory", "user"})
_VALID_SOURCES = frozenset({"builtin-import", "builtin-mirror", "builtin-reconcile"})
_DROP_MAGIC = b"BYTDROP1"
_DROP_HEADER = struct.Struct(">8sQI4x")
_DROP_SLOT = struct.Struct(">d")
_ATTEMPT_FULL_MAGIC = b"BYTFULL1\n"
_DROP_BATCH_GUARD = threading.Lock()
_DROP_BATCHES: dict[str, "_DropBatchState"] = {}
_SATURATION_GUARD = threading.Lock()
_SATURATION_UNTIL: dict[str, float] = {}
_PENDING_COUNTS: dict[str, tuple[int, float]] = {}
_SATURATION_INFLIGHT: set[str] = set()
_MARKER_IDENTITIES: dict[str, tuple[int, int, int, int, int, int]] = {}
_MARKER_PROBES: set[str] = set()
_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"),
    re.compile(r"\b(?:hf_|npm_|glpat-)[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bpypi-[A-Za-z0-9_-]{30,}\b"),
    re.compile(r"\b[A-Za-z0-9_-]{23,28}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{25,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    re.compile(r"(?i)\b[0-9a-f]{64}\b"),
    re.compile(r"(?i)\b[a-z][a-z0-9+.-]*://[^\s/:]+:[^\s/@]+@"),
    re.compile(
        r"(?i)\b(?:password|passwd|api[_ -]?key|access[_ -]?token|auth[_ -]?token|token|secret)"
        r"\s*[:=]\s*[^\s,;]{12,}"
    ),
)
_ENTROPY_TOKEN = re.compile(r"(?<![A-Za-z0-9_+/=-])[A-Za-z0-9_+/=-]{32,}(?![A-Za-z0-9_+/=-])")


def _fsync_directory(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at    REAL NOT NULL,
    updated_at    REAL NOT NULL,
    target        TEXT NOT NULL CHECK(target IN ('memory', 'user')),
    kind          TEXT NOT NULL,
    content       TEXT NOT NULL,
    content_hash  TEXT NOT NULL,
    source_kind   TEXT NOT NULL,
    importance    REAL NOT NULL DEFAULT 0.8,
    confidence    REAL NOT NULL DEFAULT 1.0,
    active        INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0, 1)),
    superseded_by INTEGER REFERENCES events(id),
    deleted_at    REAL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_events_active_unique
ON events(target, content_hash) WHERE active = 1;
CREATE INDEX IF NOT EXISTS idx_events_active_updated
ON events(active, updated_at DESC);

CREATE VIRTUAL TABLE IF NOT EXISTS events_fts USING fts5(
    content,
    content='events',
    content_rowid='id',
    tokenize='unicode61'
);
CREATE TRIGGER IF NOT EXISTS events_ai AFTER INSERT ON events BEGIN
    INSERT INTO events_fts(rowid, content) VALUES (new.id, new.content);
END;
CREATE TRIGGER IF NOT EXISTS events_ad AFTER DELETE ON events BEGIN
    INSERT INTO events_fts(events_fts, rowid, content)
    VALUES ('delete', old.id, old.content);
END;
CREATE TRIGGER IF NOT EXISTS events_au AFTER UPDATE OF content ON events BEGIN
    INSERT INTO events_fts(events_fts, rowid, content)
    VALUES ('delete', old.id, old.content);
    INSERT INTO events_fts(rowid, content) VALUES (new.id, new.content);
END;

CREATE TABLE IF NOT EXISTS write_audit (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at  REAL NOT NULL,
    action      TEXT NOT NULL,
    target      TEXT NOT NULL,
    result      TEXT NOT NULL,
    event_id    INTEGER REFERENCES events(id) ON DELETE CASCADE,
    source_kind TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS retrieval_audit (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at     REAL NOT NULL,
    result_count    INTEGER NOT NULL,
    qualified_count INTEGER NOT NULL DEFAULT 0,
    score_sum       REAL NOT NULL DEFAULT 0,
    rendered_chars  INTEGER NOT NULL,
    latency_ms     REAL NOT NULL,
    outcome        TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS retrieval_candidate (
    audit_id INTEGER NOT NULL REFERENCES retrieval_audit(id) ON DELETE CASCADE,
    event_id INTEGER NOT NULL REFERENCES events(id) ON DELETE CASCADE,
    score    REAL NOT NULL,
    PRIMARY KEY (audit_id, event_id)
);

CREATE TABLE IF NOT EXISTS canonical_state (
    target        TEXT PRIMARY KEY CHECK(target IN ('memory', 'user')),
    fingerprint   TEXT NOT NULL,
    entry_count   INTEGER NOT NULL,
    reconciled_at REAL NOT NULL
);
"""


@dataclass(frozen=True)
class WriteResult:
    status: str
    event_id: int | None


class _AttemptEvidenceCorrupt(RuntimeError):
    pass


class _DropBatchState:
    def __init__(self) -> None:
        self.condition = threading.Condition()
        self.submitted = 0
        self.completed = 0
        self.pending_count = 0
        self.pending_latch_only = True
        self.leader = False
        self.failed_through = 0
        self.last_error: BaseException | None = None


class ByteMemStore:
    """Profile-scoped SQLite event journal for ByteMem."""

    def __init__(self, root: str | Path) -> None:
        self.root = Path(root).expanduser()
        self.db_path = self.root / "memory.db"
        self.shadow_lock_path = self.root / "shadow.lock"
        self.drop_audit_path = self.root / "dropped-evaluations.json"
        self.drop_lock_path = self.root / "dropped-evaluations.lock"
        self.attempt_lock_path = self.root / "attempt.lock"
        self.attempt_audit_path = self.root / "evaluation-attempts.log"
        self.attempt_full_path = self.root / "evaluation-attempts.full"
        self._retention_days = 30
        self._max_audit_rows = 5000

    def validate_paths(self) -> None:
        self._validate_root()
        self._validate_regular_or_missing(self.db_path)

    @staticmethod
    def _foreign_key_signature(conn: sqlite3.Connection, table: str) -> set[tuple[str, str, str, str]]:
        return {
            (str(row[2]), str(row[3]), str(row[4]), str(row[6]).upper())
            for row in conn.execute(f"PRAGMA foreign_key_list({table})").fetchall()
        }

    @classmethod
    def _repair_v2_foreign_keys(cls, conn: sqlite3.Connection) -> None:
        conn.execute(
            """
            DELETE FROM retrieval_candidate
            WHERE NOT EXISTS (
                    SELECT 1 FROM retrieval_audit
                    WHERE id=retrieval_candidate.audit_id
                )
               OR NOT EXISTS (
                    SELECT 1 FROM events
                    WHERE id=retrieval_candidate.event_id
                )
            """
        )
        conn.execute(
            """
            DELETE FROM write_audit
            WHERE event_id IS NOT NULL
              AND NOT EXISTS (SELECT 1 FROM events WHERE id=write_audit.event_id)
            """
        )
        expected_candidates = {
            ("retrieval_audit", "audit_id", "id", "CASCADE"),
            ("events", "event_id", "id", "CASCADE"),
        }
        if cls._foreign_key_signature(conn, "retrieval_candidate") != expected_candidates:
            conn.execute("DROP TABLE IF EXISTS bytemem_migrate_retrieval_candidate")
            conn.execute(
                """
                CREATE TABLE bytemem_migrate_retrieval_candidate (
                    audit_id INTEGER NOT NULL REFERENCES retrieval_audit(id) ON DELETE CASCADE,
                    event_id INTEGER NOT NULL REFERENCES events(id) ON DELETE CASCADE,
                    score REAL NOT NULL,
                    PRIMARY KEY (audit_id, event_id)
                )
                """
            )
            conn.execute(
                """
                INSERT OR IGNORE INTO bytemem_migrate_retrieval_candidate(audit_id,event_id,score)
                SELECT candidate.audit_id,candidate.event_id,candidate.score
                FROM retrieval_candidate AS candidate
                JOIN retrieval_audit AS audit ON audit.id=candidate.audit_id
                JOIN events AS event ON event.id=candidate.event_id
                """
            )
            conn.execute("DROP TABLE retrieval_candidate")
            conn.execute(
                "ALTER TABLE bytemem_migrate_retrieval_candidate RENAME TO retrieval_candidate"
            )

        expected_writes = {("events", "event_id", "id", "CASCADE")}
        if cls._foreign_key_signature(conn, "write_audit") != expected_writes:
            conn.execute("DROP TABLE IF EXISTS bytemem_migrate_write_audit")
            conn.execute(
                """
                CREATE TABLE bytemem_migrate_write_audit (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at REAL NOT NULL,
                    action TEXT NOT NULL,
                    target TEXT NOT NULL,
                    result TEXT NOT NULL,
                    event_id INTEGER REFERENCES events(id) ON DELETE CASCADE,
                    source_kind TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                INSERT INTO bytemem_migrate_write_audit(
                    id,created_at,action,target,result,event_id,source_kind
                )
                SELECT write.id,write.created_at,write.action,write.target,
                       write.result,write.event_id,write.source_kind
                FROM write_audit AS write
                WHERE write.event_id IS NULL
                   OR EXISTS (SELECT 1 FROM events WHERE id=write.event_id)
                ORDER BY write.id
                """
            )
            conn.execute("DROP TABLE write_audit")
            conn.execute("ALTER TABLE bytemem_migrate_write_audit RENAME TO write_audit")

        if cls._foreign_key_signature(conn, "retrieval_candidate") != expected_candidates:
            raise RuntimeError("ByteMem v2 migration could not restore candidate foreign keys")
        if cls._foreign_key_signature(conn, "write_audit") != expected_writes:
            raise RuntimeError("ByteMem v2 migration could not restore write-audit foreign keys")

    def initialize(self, *, retention_days: int = 30, max_rows: int = 5000) -> None:
        self._retention_days = max(1, int(retention_days))
        self._max_audit_rows = max(1, int(max_rows))
        self.validate_paths()
        self.root.mkdir(parents=True, exist_ok=True)
        os.chmod(self.root, 0o700)
        attempt_marker_corrupt_before_hardening = (
            self._attempt_full_marker_state() == "corrupt"
        )
        with closing(self._connect()) as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            version = int(conn.execute("PRAGMA user_version").fetchone()[0])
            if version not in {0, 2, _SCHEMA_VERSION}:
                raise RuntimeError(f"unsupported ByteMem schema version: {version}")
            if version == 2:
                conn.executescript(_SCHEMA)
                conn.execute("BEGIN IMMEDIATE")
                columns = {
                    str(row[1])
                    for row in conn.execute("PRAGMA table_info(retrieval_audit)").fetchall()
                }
                if "qualified_count" not in columns:
                    conn.execute(
                        "ALTER TABLE retrieval_audit ADD COLUMN qualified_count INTEGER NOT NULL DEFAULT 0"
                    )
                if "score_sum" not in columns:
                    conn.execute(
                        "ALTER TABLE retrieval_audit ADD COLUMN score_sum REAL NOT NULL DEFAULT 0"
                    )
                self._repair_v2_foreign_keys(conn)
                conn.execute(
                    """
                    UPDATE retrieval_audit
                    SET qualified_count=(
                            SELECT COUNT(*) FROM retrieval_candidate
                            WHERE audit_id=retrieval_audit.id AND score>=0.65
                        ),
                        score_sum=COALESCE((
                            SELECT SUM(score) FROM retrieval_candidate
                            WHERE audit_id=retrieval_audit.id
                        ), 0)
                    """
                )
                violations = conn.execute("PRAGMA foreign_key_check").fetchall()
                if violations:
                    conn.rollback()
                    raise RuntimeError("ByteMem v2 migration found unresolved foreign-key violations")
            else:
                conn.executescript(_SCHEMA)
                conn.execute("BEGIN IMMEDIATE")
            conn.execute(f"PRAGMA user_version = {_SCHEMA_VERSION}")
            self._prune_audits(
                conn,
                now=time.time(),
                retention_days=retention_days,
                max_rows=max_rows,
            )
            conn.commit()
        self._harden_permissions()
        self.scrub_legacy_secrets()
        self._prune_drop_file(retention_days=retention_days, max_rows=max_rows)
        self._prune_attempt_file(
            retention_days=retention_days,
            max_rows=max_rows,
            preexisting_corruption=attempt_marker_corrupt_before_hardening,
        )
        self._harden_permissions()

    def schema_version(self) -> int:
        with closing(self._connect()) as conn:
            return int(conn.execute("PRAGMA user_version").fetchone()[0])

    def _unsafe_canonical_targets(
        self,
        event_rows: Iterable[sqlite3.Row],
        state_rows: Iterable[sqlite3.Row],
    ) -> set[str]:
        active_hashes: dict[str, list[str]] = {"memory": [], "user": []}
        for row in event_rows:
            content = str(row["content"])
            if int(row["active"]) and not self.contains_likely_secret(content):
                active_hashes.setdefault(str(row["target"]), []).append(str(row["content_hash"]))
        return {
            str(row["target"])
            for row in state_rows
            if str(row["fingerprint"])
            != self._canonical_fingerprint(
                str(row["target"]), active_hashes.get(str(row["target"]), [])
            )
        }

    def scrub_legacy_secrets(self) -> int:
        """Physically erase legacy secret rows and unsafe canonical fingerprints."""
        with self.shadow_lock():
            with closing(self._connect()) as conn:
                rows = conn.execute(
                    "SELECT id,target,content,content_hash,active FROM events"
                ).fetchall()
                states = conn.execute(
                    "SELECT target,fingerprint FROM canonical_state"
                ).fetchall()
            rejected = any(self.contains_likely_secret(str(row["content"])) for row in rows)
            if not rejected and not self._unsafe_canonical_targets(rows, states):
                return 0
            removed = self._retry_locked(self._scrub_legacy_secrets_once)
        self._harden_permissions()
        return int(removed)

    def _scrub_legacy_secrets_once(self) -> int:
        conn = self._connect()
        changed_journal = False
        in_transaction = False
        try:
            checkpoint = conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
            if checkpoint is not None and int(checkpoint[0]) != 0:
                raise RuntimeError("secret scrub blocked by an active database reader")
            mode = str(conn.execute("PRAGMA journal_mode=DELETE").fetchone()[0]).casefold()
            if mode != "delete":
                raise RuntimeError("could not enter exclusive secret-scrub mode")
            changed_journal = True
            conn.execute("PRAGMA locking_mode=EXCLUSIVE")
            conn.execute("BEGIN EXCLUSIVE")
            in_transaction = True
            rows = conn.execute(
                "SELECT id,target,content,content_hash,active FROM events"
            ).fetchall()
            states = conn.execute(
                "SELECT target,fingerprint FROM canonical_state"
            ).fetchall()
            rejected = [row for row in rows if self.contains_likely_secret(str(row["content"]))]
            unsafe_targets = self._unsafe_canonical_targets(rows, states)
            if not rejected and not unsafe_targets:
                conn.rollback()
                in_transaction = False
                return 0
            ids = [int(row["id"]) for row in rejected]
            secret_targets = {str(row["target"]) for row in rejected}
            targets = sorted(secret_targets | unsafe_targets)
            if ids:
                placeholders = ",".join("?" for _ in ids)
                conn.execute(
                    f"UPDATE events SET superseded_by=NULL WHERE superseded_by IN ({placeholders})",
                    tuple(ids),
                )
                conn.execute(f"DELETE FROM events WHERE id IN ({placeholders})", tuple(ids))
            for target in targets:
                conn.execute("DELETE FROM canonical_state WHERE target=?", (target,))
                count = sum(str(row["target"]) == target for row in rejected)
                self._record_write(
                    conn,
                    "secret-scrub" if count else "fingerprint-scrub",
                    target,
                    f"scrubbed:{count if count else 1}",
                    None,
                    "builtin-reconcile",
                )
            conn.commit()
            in_transaction = False
            conn.execute("VACUUM")
            mode = str(conn.execute("PRAGMA journal_mode=WAL").fetchone()[0]).casefold()
            changed_journal = False
            if mode != "wal":
                raise RuntimeError("secret scrub could not restore WAL mode")
            checkpoint = conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
            if checkpoint is not None and int(checkpoint[0]) != 0:
                raise RuntimeError("secret scrub physical cleanup was incomplete")
            return len(ids)
        finally:
            if in_transaction:
                conn.rollback()
            if changed_journal:
                try:
                    conn.execute("PRAGMA journal_mode=WAL")
                except sqlite3.Error:
                    pass
            conn.close()

    def add_event(
        self,
        content: str,
        *,
        target: str,
        source_kind: str = "builtin-mirror",
        importance: float | None = None,
        confidence: float = 1.0,
    ) -> WriteResult:
        with self.shadow_lock():
            return self._retry_locked(lambda: self._add_event_once(
                content,
                target=target,
                source_kind=source_kind,
                importance=importance,
                confidence=confidence,
            ))

    def _add_event_once(
        self,
        content: str,
        *,
        target: str,
        source_kind: str = "builtin-mirror",
        importance: float | None = None,
        confidence: float = 1.0,
    ) -> WriteResult:
        text = self._normalize_content(content)
        self._validate_target(target)
        source_kind = self._validate_source(source_kind)
        if self.contains_likely_secret(text):
            self._audit_without_content("add", target, "rejected-secret", source_kind)
            return WriteResult("rejected-secret", None)
        now = time.time()
        content_hash = self._content_hash(target, text)
        weight = self._bounded(importance if importance is not None else (0.9 if target == "user" else 0.8))
        confidence = self._bounded(confidence)
        with closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            cursor = conn.execute(
                """
                INSERT OR IGNORE INTO events (
                    created_at, updated_at, target, kind, content, content_hash,
                    source_kind, importance, confidence
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (now, now, target, self._kind(target), text, content_hash,
                 source_kind, weight, confidence),
            )
            if cursor.rowcount:
                event_id = int(cursor.lastrowid)
                status = "added"
            else:
                row = conn.execute(
                    "SELECT id FROM events WHERE target=? AND content_hash=? AND active=1",
                    (target, content_hash),
                ).fetchone()
                if row is None:
                    raise RuntimeError("event insert was ignored without an active duplicate")
                event_id = int(row["id"])
                status = "duplicate"
            self._record_write(conn, "add", target, status, event_id, source_kind)
            conn.commit()
        self._harden_permissions()
        return WriteResult(status, event_id)

    def replace_event(
        self,
        content: str,
        *,
        target: str,
        old_text: str,
        source_kind: str = "builtin-mirror",
    ) -> WriteResult:
        with self.shadow_lock():
            return self._retry_locked(lambda: self._replace_event_once(
                content,
                target=target,
                old_text=old_text,
                source_kind=source_kind,
            ))

    def _replace_event_once(
        self,
        content: str,
        *,
        target: str,
        old_text: str,
        source_kind: str = "builtin-mirror",
    ) -> WriteResult:
        text = self._normalize_content(content)
        needle = self._validate_old_text(old_text)
        self._validate_target(target)
        source_kind = self._validate_source(source_kind)
        if self.contains_likely_secret(text) or self.contains_likely_secret(needle):
            self._audit_without_content("replace", target, "rejected-secret", source_kind)
            return WriteResult("rejected-secret", None)
        now = time.time()
        content_hash = self._content_hash(target, text)
        with closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            rows = conn.execute(
                "SELECT id FROM events WHERE target=? AND active=1 AND instr(content,?)>0 ORDER BY id",
                (target, needle),
            ).fetchall()
            if not rows:
                self._record_write(conn, "replace", target, "not-found", None, source_kind)
                conn.commit()
                return WriteResult("not-found", None)
            cursor = conn.execute(
                """
                INSERT OR IGNORE INTO events (
                    created_at, updated_at, target, kind, content, content_hash,
                    source_kind, importance, confidence
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1.0)
                """,
                (now, now, target, self._kind(target), text, content_hash,
                 source_kind, 0.9 if target == "user" else 0.8),
            )
            if cursor.rowcount:
                event_id = int(cursor.lastrowid)
            else:
                event_id = int(conn.execute(
                    "SELECT id FROM events WHERE target=? AND content_hash=? AND active=1",
                    (target, content_hash),
                ).fetchone()["id"])
            old_ids = [int(row["id"]) for row in rows if int(row["id"]) != event_id]
            if old_ids:
                placeholders = ",".join("?" for _ in old_ids)
                conn.execute(
                    f"UPDATE events SET active=0, updated_at=?, superseded_by=? WHERE id IN ({placeholders})",
                    (now, event_id, *old_ids),
                )
            self._record_write(conn, "replace", target, f"replaced:{len(old_ids)}", event_id, source_kind)
            conn.commit()
        self._harden_permissions()
        return WriteResult("replaced", event_id)

    def remove_event(
        self,
        *,
        target: str,
        old_text: str,
        source_kind: str = "builtin-mirror",
    ) -> WriteResult:
        with self.shadow_lock():
            return self._retry_locked(lambda: self._remove_event_once(
                target=target,
                old_text=old_text,
                source_kind=source_kind,
            ))

    def _remove_event_once(
        self,
        *,
        target: str,
        old_text: str,
        source_kind: str = "builtin-mirror",
    ) -> WriteResult:
        needle = self._validate_old_text(old_text)
        self._validate_target(target)
        source_kind = self._validate_source(source_kind)
        if self.contains_likely_secret(needle):
            self._audit_without_content("remove", target, "rejected-secret", source_kind)
            return WriteResult("rejected-secret", None)
        now = time.time()
        with closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            rows = conn.execute(
                "SELECT id FROM events WHERE target=? AND active=1 AND instr(content,?)>0 ORDER BY id",
                (target, needle),
            ).fetchall()
            ids = [int(row["id"]) for row in rows]
            if ids:
                placeholders = ",".join("?" for _ in ids)
                conn.execute(
                    f"UPDATE events SET active=0,updated_at=?,deleted_at=? WHERE id IN ({placeholders})",
                    (now, now, *ids),
                )
                status, event_id = "removed", ids[0]
            else:
                status, event_id = "not-found", None
            self._record_write(conn, "remove", target, f"{status}:{len(ids)}", event_id, source_kind)
            conn.commit()
        self._harden_permissions()
        return WriteResult(status, event_id)

    def reconcile(self, *, target: str, entries: Iterable[str], fingerprint: str) -> dict[str, int]:
        materialized = tuple(entries)
        with self.shadow_lock():
            return self._retry_locked(lambda: self._reconcile_once(
                target=target,
                entries=materialized,
                fingerprint=fingerprint,
            ))

    def _reconcile_once(self, *, target: str, entries: Iterable[str], fingerprint: str) -> dict[str, int]:
        self._validate_target(target)
        desired: dict[str, str] = {}
        rejected = 0
        for raw in entries:
            text = self._normalize_content(raw)
            if self.contains_likely_secret(text):
                rejected += 1
                continue
            desired[self._content_hash(target, text)] = text
        safe_fingerprint = self._canonical_fingerprint(target, desired)
        now = time.time()
        added = removed = 0
        with closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            state = conn.execute(
                "SELECT fingerprint FROM canonical_state WHERE target=?",
                (target,),
            ).fetchone()
            active = conn.execute(
                "SELECT id,content_hash FROM events WHERE target=? AND active=1",
                (target,),
            ).fetchall()
            active_hashes = {str(row["content_hash"]): int(row["id"]) for row in active}
            if (
                not rejected
                and state is not None
                and str(state["fingerprint"]) == safe_fingerprint
                and set(active_hashes) == set(desired)
            ):
                conn.commit()
                return {"added": 0, "removed": 0, "rejected-secret": 0}
            for content_hash, text in desired.items():
                if content_hash in active_hashes:
                    continue
                cursor = conn.execute(
                    """
                    INSERT OR IGNORE INTO events (
                        created_at,updated_at,target,kind,content,content_hash,
                        source_kind,importance,confidence
                    ) VALUES (?,?,?,?,?,?,?,?,1.0)
                    """,
                    (now, now, target, self._kind(target), text, content_hash,
                     "builtin-reconcile", 0.9 if target == "user" else 0.8),
                )
                added += int(bool(cursor.rowcount))
            stale_ids = [event_id for content_hash, event_id in active_hashes.items() if content_hash not in desired]
            if stale_ids:
                placeholders = ",".join("?" for _ in stale_ids)
                conn.execute(
                    f"UPDATE events SET active=0,updated_at=?,deleted_at=? WHERE id IN ({placeholders})",
                    (now, now, *stale_ids),
                )
                removed = len(stale_ids)
            conn.execute(
                """
                INSERT INTO canonical_state(target,fingerprint,entry_count,reconciled_at)
                VALUES(?,?,?,?)
                ON CONFLICT(target) DO UPDATE SET
                    fingerprint=excluded.fingerprint,
                    entry_count=excluded.entry_count,
                    reconciled_at=excluded.reconciled_at
                """,
                (target, safe_fingerprint, len(desired), now),
            )
            if added or removed:
                self._record_write(
                    conn,
                    "reconcile",
                    target,
                    f"added:{added},removed:{removed}",
                    None,
                    "builtin-reconcile",
                )
            if rejected:
                self._record_write(
                    conn,
                    "reconcile-secret",
                    target,
                    f"rejected-secret:{rejected}",
                    None,
                    "builtin-reconcile",
                )
            self._prune_audits(
                conn,
                now=now,
                retention_days=self._retention_days,
                max_rows=self._max_audit_rows,
            )
            conn.commit()
        self._harden_permissions()
        return {"added": added, "removed": removed, "rejected-secret": rejected}

    def canonical_status(self) -> list[dict[str, Any]]:
        with closing(self._connect()) as conn:
            return [dict(row) for row in conn.execute(
                "SELECT * FROM canonical_state ORDER BY target"
            ).fetchall()]

    def record_retrieval_audit(
        self,
        *,
        candidates: list[dict[str, Any]],
        rendered_chars: int,
        latency_ms: float,
        outcome: str,
        retention_days: int | None = None,
        max_rows: int | None = None,
    ) -> int:
        retention = self._retention_days if retention_days is None else max(1, int(retention_days))
        row_cap = self._max_audit_rows if max_rows is None else max(1, int(max_rows))
        with self.shadow_lock():
            return self._retry_locked(lambda: self._record_retrieval_audit_once(
                candidates=candidates,
                rendered_chars=rendered_chars,
                latency_ms=latency_ms,
                outcome=outcome,
                retention_days=retention,
                max_rows=row_cap,
            ))

    def _record_retrieval_audit_once(
        self,
        *,
        candidates: list[dict[str, Any]],
        rendered_chars: int,
        latency_ms: float,
        outcome: str,
        retention_days: int = 30,
        max_rows: int = 5000,
    ) -> int:
        now = time.time()
        with closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            scores = [float(row.get("score", 0.0)) for row in candidates]
            cursor = conn.execute(
                "INSERT INTO retrieval_audit("
                "created_at,result_count,qualified_count,score_sum,rendered_chars,latency_ms,outcome"
                ") VALUES(?,?,?,?,?,?,?)",
                (
                    now,
                    len(candidates),
                    sum(score >= 0.65 for score in scores),
                    sum(scores),
                    int(rendered_chars),
                    max(0.0, float(latency_ms)),
                    str(outcome),
                ),
            )
            audit_id = int(cursor.lastrowid)
            for row in candidates:
                conn.execute(
                    "INSERT OR IGNORE INTO retrieval_candidate(audit_id,event_id,score) VALUES(?,?,?)",
                    (audit_id, int(row["id"]), float(row.get("score", 0.0))),
                )
            self._prune_audits(
                conn,
                now=now,
                retention_days=retention_days,
                max_rows=max_rows,
            )
            conn.commit()
        self._harden_permissions()
        return audit_id

    def hard_delete_checked(
        self,
        event_id: int | None,
        *,
        canonical_entries: dict[str, set[str]],
    ) -> bool:
        with self.shadow_lock():
            preview = self._deletion_preview_unlocked(event_id)
            if not preview:
                return False
            if any(
                str(row["content"]) in canonical_entries.get(str(row["target"]), set())
                for row in preview
            ):
                raise RuntimeError(
                    "refusing to forget a history chain while any connected entry remains in canonical "
                    "Hermes memory; remove the current entry with the built-in memory tool first"
                )
            return self._hard_delete_once(event_id)

    def deletion_preview(self, event_id: int | None) -> list[dict[str, Any]]:
        with self.shadow_lock():
            return self._deletion_preview_unlocked(event_id)

    def _deletion_preview_unlocked(self, event_id: int | None) -> list[dict[str, Any]]:
        if event_id is None:
            return []
        with closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT id,superseded_by,target,content_hash,content FROM events"
            ).fetchall()
            _, chain = self._expand_deletion_chain(rows, int(event_id))
            return [dict(row) for row in rows if int(row["id"]) in chain]

    def _hard_delete_once(self, event_id: int | None) -> bool:
        if event_id is None:
            return False
        conn = self._connect()
        changed_journal = False
        in_transaction = False
        try:
            checkpoint = conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
            if checkpoint is not None and int(checkpoint[0]) != 0:
                raise RuntimeError("secure deletion blocked by an active database reader")
            mode = str(conn.execute("PRAGMA journal_mode=DELETE").fetchone()[0]).casefold()
            if mode != "delete":
                raise RuntimeError("could not enter exclusive deletion mode")
            changed_journal = True
            conn.execute("PRAGMA locking_mode=EXCLUSIVE")
            conn.execute("BEGIN EXCLUSIVE")
            in_transaction = True
            requested = conn.execute(
                "SELECT id,target,content_hash FROM events WHERE id=?",
                (int(event_id),),
            ).fetchone()
            if requested is None:
                conn.rollback()
                in_transaction = False
                return False
            target = str(requested["target"])
            content_hash = str(requested["content_hash"])
            rows = conn.execute("SELECT id,superseded_by,target,content_hash FROM events").fetchall()
            target, chain = self._expand_deletion_chain(rows, int(event_id))
            placeholders = ",".join("?" for _ in chain)
            conn.execute(
                f"UPDATE events SET superseded_by=NULL WHERE superseded_by IN ({placeholders})",
                tuple(chain),
            )
            conn.execute(f"DELETE FROM events WHERE id IN ({placeholders})", tuple(chain))
            conn.execute("DELETE FROM canonical_state WHERE target=?", (target,))
            conn.commit()
            in_transaction = False
            conn.execute("VACUUM")
            mode = str(conn.execute("PRAGMA journal_mode=WAL").fetchone()[0]).casefold()
            changed_journal = False
            if mode != "wal":
                raise RuntimeError("secure deletion could not restore WAL mode")
            checkpoint = conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
            if checkpoint is not None and int(checkpoint[0]) != 0:
                raise RuntimeError("secure deletion cleanup was not physically completed")
        finally:
            if in_transaction:
                conn.rollback()
            if changed_journal:
                try:
                    conn.execute("PRAGMA journal_mode=WAL")
                except sqlite3.Error:
                    pass
            conn.close()
        self._harden_permissions()
        return True

    @staticmethod
    def _expand_deletion_chain(rows: list[sqlite3.Row], event_id: int) -> tuple[str, set[int]]:
        requested = next((row for row in rows if int(row["id"]) == int(event_id)), None)
        if requested is None:
            return "", set()
        target = str(requested["target"])
        content_hash = str(requested["content_hash"])
        links = {int(row["id"]): row["superseded_by"] for row in rows}
        chain = {
            int(row["id"])
            for row in rows
            if str(row["target"]) == target and str(row["content_hash"]) == content_hash
        }
        changed = True
        while changed:
            changed = False
            for current, parent in links.items():
                if current in chain or (parent is not None and int(parent) in chain):
                    before = len(chain)
                    chain.add(current)
                    if parent is not None:
                        chain.add(int(parent))
                    changed = changed or len(chain) != before
        return target, chain

    @contextmanager
    def shadow_lock(self):
        self._validate_root()
        key = os.path.abspath(os.fspath(self.shadow_lock_path))
        with _SHADOW_PROCESS_GUARD:
            process_lock = _SHADOW_PROCESS_LOCKS.setdefault(key, threading.RLock())
        with process_lock:
            depths = getattr(_SHADOW_DEPTH, "values", None)
            if depths is None:
                depths = {}
                _SHADOW_DEPTH.values = depths
            if depths.get(key, 0):
                depths[key] += 1
                try:
                    yield
                finally:
                    depths[key] -= 1
                return

            self.root.mkdir(parents=True, exist_ok=True)
            self._validate_regular_or_missing(self.shadow_lock_path)
            flags = os.O_RDWR | os.O_CREAT
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            fd = os.open(self.shadow_lock_path, flags, 0o600)
            depths[key] = 1
            try:
                os.chmod(self.shadow_lock_path, 0o600)
                fcntl.flock(fd, fcntl.LOCK_EX)
                yield
            finally:
                depths.pop(key, None)
                fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)

    def maintain(
        self,
        *,
        retention_days: int | None = None,
        max_rows: int | None = None,
    ) -> None:
        retention = self._retention_days if retention_days is None else max(1, int(retention_days))
        row_cap = self._max_audit_rows if max_rows is None else max(1, int(max_rows))
        with self.shadow_lock():
            self._retry_locked(lambda: self._maintain_once(retention, row_cap))
            self._prune_drop_file(retention_days=retention, max_rows=row_cap)
            self._prune_attempt_file(retention_days=retention, max_rows=row_cap)

    def _maintain_once(self, retention_days: int, max_rows: int) -> None:
        with closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            self._prune_audits(
                conn,
                now=time.time(),
                retention_days=retention_days,
                max_rows=max_rows,
            )
            conn.commit()
        self._harden_permissions()

    @contextmanager
    def _drop_lock(self):
        self._validate_root()
        self.root.mkdir(parents=True, exist_ok=True)
        self._validate_regular_or_missing(self.drop_lock_path)
        flags = os.O_RDWR | os.O_CREAT
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(self.drop_lock_path, flags, 0o600)
        try:
            os.fchmod(fd, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    @staticmethod
    def _decode_drop_payload(raw: bytes) -> tuple[list[float], int | None, int, bool]:
        if not raw:
            return [], None, 0, True
        if len(raw) >= _DROP_HEADER.size and raw.startswith(_DROP_MAGIC):
            try:
                magic, sequence, capacity = _DROP_HEADER.unpack_from(raw)
            except struct.error:
                return [], None, 0, False
            if (
                magic != _DROP_MAGIC
                or capacity < 1
                or capacity > 100
                or len(raw) != _DROP_HEADER.size + capacity * _DROP_SLOT.size
            ):
                return [], None, 0, False
            values: list[float] = []
            valid = True
            for index in range(capacity):
                offset = _DROP_HEADER.size + index * _DROP_SLOT.size
                try:
                    value = float(_DROP_SLOT.unpack_from(raw, offset)[0])
                except (OverflowError, struct.error, TypeError, ValueError):
                    valid = False
                    continue
                if value == 0.0:
                    continue
                if math.isfinite(value) and value > 0:
                    values.append(value)
                else:
                    valid = False
            if int(sequence) < len(values):
                valid = False
            return values, int(capacity), int(sequence), valid
        if len(raw) > 64 * 1024:
            return [], None, 0, False
        try:
            legacy = json.loads(raw.decode("utf-8"))
        except (UnicodeError, ValueError, TypeError, OverflowError, RecursionError):
            return [], None, 0, False
        if not isinstance(legacy, list):
            return [], None, 0, False
        timestamps: list[float] = []
        valid = True
        for value in legacy[-100:]:
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                valid = False
                continue
            try:
                converted = float(value)
            except (OverflowError, TypeError, ValueError):
                valid = False
                continue
            if not math.isfinite(converted) or converted <= 0:
                valid = False
                continue
            timestamps.append(converted)
        return timestamps, None, 0, valid

    @staticmethod
    def _pwrite_all(fd: int, payload: bytes, offset: int) -> None:
        view = memoryview(payload)
        position = int(offset)
        while view:
            written = os.pwrite(fd, view, position)
            if written <= 0:
                raise OSError("short write while recording dropped evaluation")
            view = view[written:]
            position += written

    def record_dropped_evaluation(
        self,
        *,
        retention_days: int | None = None,
        max_rows: int | None = None,
        count: int = 1,
        latch: bool = False,
    ) -> None:
        additions = max(0, int(count))
        if additions == 0:
            return
        key = os.path.abspath(os.fspath(self.drop_audit_path))
        with _DROP_BATCH_GUARD:
            state = _DROP_BATCHES.setdefault(key, _DropBatchState())
        with state.condition:
            state.submitted += 1
            request_id = state.submitted
            state.pending_count += additions
            state.pending_latch_only = state.pending_latch_only and bool(latch)
            while True:
                if state.completed >= request_id:
                    if request_id <= state.failed_through and state.last_error is not None:
                        raise state.last_error
                    return
                if not state.leader:
                    state.leader = True
                    break
                state.condition.wait()

        # A one-millisecond coalescing window lets concurrent provider
        # instances share one durable ring update instead of serializing an
        # fsync per dropped attempt.
        time.sleep(0.001)
        with state.condition:
            batch_count = state.pending_count
            batch_latch = state.pending_latch_only
            through = state.submitted
            state.pending_count = 0
            state.pending_latch_only = True

        try:
            self._record_dropped_evaluation_once(
                retention_days=retention_days,
                max_rows=max_rows,
                count=batch_count,
                latch=batch_latch,
            )
        except BaseException as exc:
            with state.condition:
                state.failed_through = max(state.failed_through, through)
                state.last_error = exc
                state.completed = max(state.completed, through)
                state.leader = False
                state.condition.notify_all()
            raise
        with state.condition:
            state.completed = max(state.completed, through)
            state.leader = False
            state.condition.notify_all()

    def _record_dropped_evaluation_once(
        self,
        *,
        retention_days: int | None = None,
        max_rows: int | None = None,
        count: int = 1,
        latch: bool = False,
    ) -> None:
        retention = self._retention_days if retention_days is None else max(1, int(retention_days))
        configured_cap = self._max_audit_rows if max_rows is None else max(1, int(max_rows))
        row_cap = self._attempt_row_cap(configured_cap)
        additions = max(0, min(int(count), row_cap))
        cutoff = time.time() - retention * 86400
        now = time.time()
        with self._drop_lock():
            self._validate_regular_or_missing(self.drop_audit_path)
            raw = self.drop_audit_path.read_bytes() if self.drop_audit_path.exists() else b""
            timestamps, capacity, sequence, valid = self._decode_drop_payload(raw)
            recent = [value for value in timestamps if value >= cutoff] if valid else []
            if not valid:
                capacity = None
                sequence = 0
            if latch and capacity == row_cap and recent:
                return
            if capacity != row_cap:
                kept = recent
                kept.extend([now] * additions)
                self._write_drop_timestamps(kept[-row_cap:], row_cap=row_cap)
                return
            flags = os.O_RDWR
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            data_fd = os.open(self.drop_audit_path, flags)
            try:
                os.fchmod(data_fd, 0o600)
                for index in range(row_cap):
                    offset = _DROP_HEADER.size + index * _DROP_SLOT.size
                    value = float(_DROP_SLOT.unpack_from(raw, offset)[0])
                    if value > 0 and value < cutoff:
                        self._pwrite_all(data_fd, _DROP_SLOT.pack(0.0), offset)
                for _ in range(additions):
                    slot = sequence % row_cap
                    self._pwrite_all(
                        data_fd,
                        _DROP_SLOT.pack(now),
                        _DROP_HEADER.size + slot * _DROP_SLOT.size,
                    )
                    sequence += 1
                self._pwrite_all(
                    data_fd,
                    _DROP_HEADER.pack(_DROP_MAGIC, sequence, row_cap),
                    0,
                )
                (os.fdatasync if hasattr(os, "fdatasync") else os.fsync)(data_fd)
            finally:
                os.close(data_fd)

    def _prune_drop_file(self, *, retention_days: int, max_rows: int) -> None:
        with self._drop_lock():
            cutoff = time.time() - max(1, int(retention_days)) * 86400
            raw = self.drop_audit_path.read_bytes() if self.drop_audit_path.exists() else b""
            decoded, _capacity, _sequence, valid = self._decode_drop_payload(raw)
            # Non-empty malformed evidence is itself durable failure evidence;
            # never normalize it into a clean zero-error report.
            timestamps = (
                [value for value in decoded if value >= cutoff]
                if valid
                else [time.time()]
            )
            row_cap = self._attempt_row_cap(max_rows)
            self._write_drop_timestamps(timestamps[-row_cap:], row_cap=row_cap)

    def _write_drop_timestamps(self, timestamps: list[float], *, row_cap: int) -> None:
        capacity = self._attempt_row_cap(row_cap)
        selected = [float(value) for value in timestamps[-capacity:]]
        if not selected and not self.drop_audit_path.exists():
            return
        payload = bytearray(_DROP_HEADER.pack(_DROP_MAGIC, len(selected), capacity))
        payload.extend(b"\0" * (capacity * _DROP_SLOT.size))
        for index, value in enumerate(selected):
            _DROP_SLOT.pack_into(payload, _DROP_HEADER.size + index * _DROP_SLOT.size, value)
        temp = self.root / f".dropped.{os.getpid()}.{time.time_ns()}.tmp"
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp, self.drop_audit_path)
            os.chmod(self.drop_audit_path, 0o600)
            _fsync_directory(self.root)
        finally:
            if temp.exists():
                temp.unlink()

    def list_dropped_evaluations(self, *, since: float | None = None) -> list[float]:
        if self.drop_audit_path.is_symlink():
            raise RuntimeError("dropped-evaluation audit must not be a symlink")
        if not self.drop_audit_path.exists():
            return []
        try:
            timestamps, _capacity, _sequence, valid = self._decode_drop_payload(
                self.drop_audit_path.read_bytes()
            )
        except OSError:
            return []
        if not valid:
            raise RuntimeError("dropped-evaluation evidence is corrupt")
        if since is not None:
            timestamps = [value for value in timestamps if value >= float(since)]
        return timestamps

    @contextmanager
    def _attempt_lock(self, *, timeout: float | None = None):
        self._validate_root()
        self.root.mkdir(parents=True, exist_ok=True)
        self._validate_regular_or_missing(self.attempt_lock_path)
        flags = os.O_RDWR | os.O_CREAT
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(self.attempt_lock_path, flags, 0o600)
        acquired = False
        try:
            os.chmod(self.attempt_lock_path, 0o600)
            if timeout is None:
                fcntl.flock(fd, fcntl.LOCK_EX)
                acquired = True
            else:
                deadline = time.monotonic() + max(0.0, float(timeout))
                while True:
                    try:
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        acquired = True
                        break
                    except BlockingIOError:
                        if time.monotonic() >= deadline:
                            raise TimeoutError("attempt journal lock is busy")
                        time.sleep(0.001)
            yield
        finally:
            if acquired:
                fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    @staticmethod
    def _attempt_row_cap(max_rows: int) -> int:
        # Pending markers are on the synchronous turn path. Once this cap is
        # full, new work becomes a durable drop instead of rewriting/evicting.
        return min(100, max(1, int(max_rows)))

    @staticmethod
    def _marker_identity(info: os.stat_result) -> tuple[int, int, int, int, int, int]:
        return (
            int(info.st_dev),
            int(info.st_ino),
            int(info.st_size),
            int(info.st_mtime_ns),
            int(info.st_ctime_ns),
            int(stat.S_IMODE(info.st_mode)),
        )

    def _attempt_full_marker_metadata(
        self,
    ) -> tuple[str, tuple[int, int, int, int, int, int] | None]:
        try:
            info = self.attempt_full_path.stat(follow_symlinks=False)
        except FileNotFoundError:
            return "absent", None
        except OSError:
            return "corrupt", None
        identity = self._marker_identity(info)
        if (
            not stat.S_ISREG(info.st_mode)
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_size != len(_ATTEMPT_FULL_MAGIC)
        ):
            return "corrupt", identity
        return "candidate", identity

    def _attempt_full_marker_state(self) -> str:
        metadata_state, metadata_identity = self._attempt_full_marker_metadata()
        if metadata_state == "absent":
            return "absent"
        if metadata_state != "candidate":
            return "corrupt"
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(self.attempt_full_path, flags)
        except FileNotFoundError:
            return "absent"
        except OSError:
            return "corrupt"
        try:
            opened = os.fstat(fd)
            opened_identity = self._marker_identity(opened)
            if (
                not stat.S_ISREG(opened.st_mode)
                or stat.S_IMODE(opened.st_mode) != 0o600
                or opened.st_size != len(_ATTEMPT_FULL_MAGIC)
                or opened_identity != metadata_identity
            ):
                return "corrupt"
            raw = os.read(fd, len(_ATTEMPT_FULL_MAGIC) + 1)
            current = self.attempt_full_path.stat(follow_symlinks=False)
            if self._marker_identity(current) != opened_identity:
                return "corrupt"
            return "valid" if raw == _ATTEMPT_FULL_MAGIC else "corrupt"
        except OSError:
            return "corrupt"
        finally:
            os.close(fd)

    def _set_attempt_full_marker(self, full: bool) -> None:
        saturation_key = os.path.abspath(os.fspath(self.attempt_audit_path))
        state = self._attempt_full_marker_state()
        if full and state == "valid":
            metadata_state, identity = self._attempt_full_marker_metadata()
            if metadata_state == "candidate" and identity is not None:
                with _SATURATION_GUARD:
                    _MARKER_IDENTITIES[saturation_key] = identity
            return
        if not full:
            if state != "absent":
                self._validate_regular_or_missing(self.attempt_full_path)
                self.attempt_full_path.unlink()
                _fsync_directory(self.root)
            with _SATURATION_GUARD:
                _MARKER_IDENTITIES.pop(saturation_key, None)
                _MARKER_PROBES.discard(saturation_key)
            return
        if state == "corrupt":
            self._validate_regular_or_missing(self.attempt_full_path)
        temp = self.root / f".attempt-full.{os.getpid()}.{time.time_ns()}.tmp"
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(_ATTEMPT_FULL_MAGIC)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp, self.attempt_full_path)
            os.chmod(self.attempt_full_path, 0o600)
            _fsync_directory(self.root)
        finally:
            if temp.exists():
                temp.unlink()
        metadata_state, identity = self._attempt_full_marker_metadata()
        if metadata_state != "candidate" or identity is None:
            raise RuntimeError("durable pending-capacity marker could not be verified")
        with _SATURATION_GUARD:
            _MARKER_IDENTITIES[saturation_key] = identity

    def _publish_saturation_latch(
        self,
        saturation_key: str,
        *,
        cache_without_full: bool = False,
    ) -> None:
        published = False
        try:
            self.record_dropped_evaluation(
                retention_days=self._retention_days,
                max_rows=self._max_audit_rows,
                latch=True,
            )
            published = True
        finally:
            with _SATURATION_GUARD:
                _SATURATION_INFLIGHT.discard(saturation_key)
                known_count, _observed_at = _PENDING_COUNTS.get(saturation_key, (0, 0.0))
                if published and (
                    cache_without_full
                    or known_count >= self._attempt_row_cap(self._max_audit_rows)
                ):
                    _SATURATION_UNTIL[saturation_key] = time.monotonic() + 1.0
                else:
                    _SATURATION_UNTIL.pop(saturation_key, None)

    def record_pending_evaluation(self) -> str | None:
        saturation_key = os.path.abspath(os.fspath(self.attempt_audit_path))
        capacity = self._attempt_row_cap(self._max_audit_rows)
        marker_metadata, marker_identity = self._attempt_full_marker_metadata()
        fast_saturation_leader = False
        marker_probe_leader = False
        with _SATURATION_GUARD:
            now_monotonic = time.monotonic()
            if marker_metadata == "absent":
                _SATURATION_UNTIL.pop(saturation_key, None)
                _MARKER_IDENTITIES.pop(saturation_key, None)
                known_count, _observed_at = _PENDING_COUNTS.get(saturation_key, (0, 0.0))
                if known_count >= capacity:
                    _PENDING_COUNTS.pop(saturation_key, None)
            elif marker_metadata == "candidate" and (
                marker_identity is not None
                and _MARKER_IDENTITIES.get(saturation_key) != marker_identity
            ):
                if saturation_key in _MARKER_PROBES:
                    return None
                _MARKER_PROBES.add(saturation_key)
                marker_probe_leader = True
            else:
                if marker_metadata == "corrupt":
                    _MARKER_IDENTITIES.pop(saturation_key, None)
                if _SATURATION_UNTIL.get(saturation_key, 0.0) > now_monotonic:
                    return None
                _SATURATION_UNTIL.pop(saturation_key, None)
                if saturation_key in _SATURATION_INFLIGHT:
                    return None
                _PENDING_COUNTS[saturation_key] = (capacity, now_monotonic)
                _SATURATION_INFLIGHT.add(saturation_key)
                fast_saturation_leader = True
        if marker_probe_leader:
            verified_state = self._attempt_full_marker_state()
            current_metadata, current_identity = self._attempt_full_marker_metadata()
            with _SATURATION_GUARD:
                _MARKER_PROBES.discard(saturation_key)
                now_monotonic = time.monotonic()
                if verified_state == "absent" or current_metadata == "absent":
                    _SATURATION_UNTIL.pop(saturation_key, None)
                    _MARKER_IDENTITIES.pop(saturation_key, None)
                    known_count, _observed_at = _PENDING_COUNTS.get(
                        saturation_key, (0, 0.0)
                    )
                    if known_count >= capacity:
                        _PENDING_COUNTS.pop(saturation_key, None)
                else:
                    if verified_state == "valid" and current_identity is not None:
                        _MARKER_IDENTITIES[saturation_key] = current_identity
                    else:
                        _MARKER_IDENTITIES.pop(saturation_key, None)
                    if _SATURATION_UNTIL.get(saturation_key, 0.0) > now_monotonic:
                        return None
                    _SATURATION_UNTIL.pop(saturation_key, None)
                    if saturation_key in _SATURATION_INFLIGHT:
                        return None
                    _PENDING_COUNTS[saturation_key] = (capacity, now_monotonic)
                    _SATURATION_INFLIGHT.add(saturation_key)
                    fast_saturation_leader = True
        if fast_saturation_leader:
            self._publish_saturation_latch(saturation_key)
            return None
        ticket = os.urandom(16).hex()
        at_capacity = False
        saturation_leader = False
        saturation_follower = False
        try:
            with self._attempt_lock(timeout=0.002):
                cutoff = time.time() - self._retention_days * 86400
                pending = self._read_pending_attempts_unlocked()
                recent = {
                    value: created_at
                    for value, created_at in pending.items()
                    if created_at >= cutoff
                }
                if len(recent) != len(pending):
                    self._prune_attempt_file_unlocked(
                        retention_days=self._retention_days,
                        max_rows=capacity,
                    )
                if len(recent) >= capacity:
                    at_capacity = True
                    self._set_attempt_full_marker(True)
                    with _SATURATION_GUARD:
                        _PENDING_COUNTS[saturation_key] = (len(recent), time.monotonic())
                        if _SATURATION_UNTIL.get(saturation_key, 0.0) > time.monotonic():
                            saturation_follower = True
                        elif saturation_key in _SATURATION_INFLIGHT:
                            saturation_follower = True
                        else:
                            _SATURATION_INFLIGHT.add(saturation_key)
                            saturation_leader = True
                else:
                    created_at = time.time()
                    self._append_attempt_unlocked("P", ticket, created_at)
                    new_count = len(recent) + 1
                    if new_count >= capacity:
                        self._set_attempt_full_marker(True)
                    with _SATURATION_GUARD:
                        _PENDING_COUNTS[saturation_key] = (new_count, time.monotonic())
        except TimeoutError:
            with _SATURATION_GUARD:
                if _SATURATION_UNTIL.get(saturation_key, 0.0) > time.monotonic():
                    return None
                if saturation_key in _SATURATION_INFLIGHT:
                    return None
                _SATURATION_INFLIGHT.add(saturation_key)
            self._publish_saturation_latch(saturation_key, cache_without_full=True)
            return None
        if at_capacity:
            if saturation_follower:
                return None
            if not saturation_leader:
                raise RuntimeError("saturation coordination lost its durable latch leader")
            self._publish_saturation_latch(saturation_key)
            return None
        return ticket

    def resolve_pending_evaluation(self, ticket: str | None) -> None:
        value = str(ticket or "")
        if not re.fullmatch(r"[0-9a-f]{32}", value):
            return
        saturation_key = os.path.abspath(os.fspath(self.attempt_audit_path))
        with _SATURATION_GUARD:
            _SATURATION_UNTIL.pop(saturation_key, None)
        with self._attempt_lock():
            self._append_attempt_unlocked("R", value, time.time())
            self._prune_attempt_file_unlocked(
                retention_days=self._retention_days,
                max_rows=self._attempt_row_cap(self._max_audit_rows),
            )

    def list_pending_evaluations(self, *, since: float | None = None) -> list[dict[str, Any]]:
        with self._attempt_lock():
            pending = self._read_pending_attempts_unlocked()
        rows = [
            {"ticket": ticket, "created_at": created_at}
            for ticket, created_at in pending.items()
            if since is None or created_at >= float(since)
        ]
        return sorted(rows, key=lambda row: (row["created_at"], row["ticket"]))

    def _append_attempt_unlocked(self, action: str, ticket: str, timestamp: float) -> None:
        self._validate_regular_or_missing(self.attempt_audit_path)
        existed = self.attempt_audit_path.exists()
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(self.attempt_audit_path, flags, 0o600)
        try:
            payload = f"{action} {ticket} {float(timestamp):.6f}\n".encode("ascii")
            view = memoryview(payload)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError("short write while recording evaluation attempt")
                view = view[written:]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.chmod(self.attempt_audit_path, 0o600)
        if not existed:
            _fsync_directory(self.root)

    def _read_pending_attempts_unlocked(self) -> dict[str, float]:
        self._validate_regular_or_missing(self.attempt_audit_path)
        if not self.attempt_audit_path.exists():
            return {}
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(self.attempt_audit_path, flags)
        except OSError as exc:
            raise _AttemptEvidenceCorrupt("unable to safely open pending-attempt evidence") from exc
        try:
            opened = os.fstat(fd)
            if (
                not stat.S_ISREG(opened.st_mode)
                or stat.S_IMODE(opened.st_mode) != 0o600
                or opened.st_size > 64 * 1024
            ):
                raise _AttemptEvidenceCorrupt("pending-attempt evidence has unsafe type, mode, or size")
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = os.read(fd, 16 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > 64 * 1024:
                    raise _AttemptEvidenceCorrupt("pending-attempt evidence is too large")
                chunks.append(chunk)
            current = self.attempt_audit_path.stat(follow_symlinks=False)
            if current.st_dev != opened.st_dev or current.st_ino != opened.st_ino:
                raise _AttemptEvidenceCorrupt("pending-attempt evidence changed while being read")
        except OSError as exc:
            raise _AttemptEvidenceCorrupt("unable to safely read pending-attempt evidence") from exc
        finally:
            os.close(fd)
        raw = b"".join(chunks)
        if not raw:
            return {}
        if not raw.endswith(b"\n"):
            raise _AttemptEvidenceCorrupt("pending-attempt evidence has a truncated record")
        try:
            lines = raw.decode("ascii").splitlines()
        except UnicodeError as exc:
            raise _AttemptEvidenceCorrupt("pending-attempt evidence is not ASCII") from exc
        if len(lines) > 1000:
            raise _AttemptEvidenceCorrupt("pending-attempt evidence has too many records")
        pending: dict[str, float] = {}
        for line in lines:
            parts = line.split()
            if (
                len(parts) != 3
                or parts[0] not in {"P", "R"}
                or not re.fullmatch(r"[0-9a-f]{32}", parts[1])
            ):
                raise _AttemptEvidenceCorrupt("pending-attempt evidence contains a malformed record")
            try:
                timestamp = float(parts[2])
            except (ValueError, OverflowError) as exc:
                raise _AttemptEvidenceCorrupt("pending-attempt evidence has an invalid timestamp") from exc
            if not math.isfinite(timestamp) or timestamp <= 0:
                raise _AttemptEvidenceCorrupt("pending-attempt evidence has an invalid timestamp")
            if parts[0] == "P":
                pending[parts[1]] = timestamp
            else:
                pending.pop(parts[1], None)
        return pending

    def _prune_attempt_file(
        self,
        *,
        retention_days: int,
        max_rows: int,
        preexisting_corruption: bool = False,
    ) -> None:
        corrupt = preexisting_corruption or self._attempt_full_marker_state() == "corrupt"
        with self._attempt_lock():
            try:
                evicted = self._prune_attempt_file_unlocked(
                    retention_days=retention_days,
                    max_rows=self._attempt_row_cap(max_rows),
                )
            except _AttemptEvidenceCorrupt:
                recovery = [(os.urandom(16).hex(), time.time())]
                self._write_pending_attempts_unlocked(
                    recovery,
                    max_rows=self._attempt_row_cap(max_rows),
                )
                evicted = 0
                corrupt = True
        additions = evicted + (1 if corrupt else 0)
        if additions:
            self.record_dropped_evaluation(
                retention_days=retention_days,
                max_rows=max_rows,
                count=additions,
            )

    def _write_pending_attempts_unlocked(
        self,
        ordered: list[tuple[str, float]],
        *,
        max_rows: int,
    ) -> None:
        temp = self.root / f".attempts.{os.getpid()}.{time.time_ns()}.tmp"
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="ascii") as handle:
                for ticket, created_at in ordered:
                    handle.write(f"P {ticket} {created_at:.6f}\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp, self.attempt_audit_path)
            os.chmod(self.attempt_audit_path, 0o600)
            _fsync_directory(self.root)
        finally:
            if temp.exists():
                temp.unlink()
        self._set_attempt_full_marker(len(ordered) >= max(1, int(max_rows)))
        saturation_key = os.path.abspath(os.fspath(self.attempt_audit_path))
        with _SATURATION_GUARD:
            _PENDING_COUNTS[saturation_key] = (len(ordered), time.monotonic())
            if len(ordered) < max(1, int(max_rows)):
                _SATURATION_UNTIL.pop(saturation_key, None)

    def _prune_attempt_file_unlocked(self, *, retention_days: int, max_rows: int) -> int:
        cutoff = time.time() - max(1, int(retention_days)) * 86400
        recent = {
            ticket: created_at
            for ticket, created_at in self._read_pending_attempts_unlocked().items()
            if created_at >= cutoff
        }
        ordered = sorted(recent.items(), key=lambda item: (item[1], item[0]))
        ordered = ordered[-max(1, int(max_rows)):]
        evicted = max(0, len(recent) - len(ordered))
        if not ordered and not self.attempt_audit_path.exists():
            self._set_attempt_full_marker(False)
            saturation_key = os.path.abspath(os.fspath(self.attempt_audit_path))
            with _SATURATION_GUARD:
                _PENDING_COUNTS[saturation_key] = (0, time.monotonic())
                _SATURATION_UNTIL.pop(saturation_key, None)
            return evicted
        self._write_pending_attempts_unlocked(ordered, max_rows=max_rows)
        return evicted

    def search_candidates(self, match_query: str, *, limit: int) -> list[dict[str, Any]]:
        if not match_query or limit <= 0:
            return []
        with closing(self._connect()) as conn:
            try:
                rows = conn.execute(
                    """
                    SELECT e.*,bm25(events_fts) AS fts_rank
                    FROM events_fts JOIN events e ON e.id=events_fts.rowid
                    WHERE events_fts MATCH ? AND e.active=1
                    ORDER BY fts_rank ASC,e.importance DESC,e.updated_at DESC LIMIT ?
                    """,
                    (match_query, int(limit)),
                ).fetchall()
            except sqlite3.OperationalError:
                return []
            return [dict(row) for row in rows]

    def list_events(self, *, active_only: bool = True) -> list[dict[str, Any]]:
        where = "WHERE active=1" if active_only else ""
        with closing(self._connect()) as conn:
            return [dict(row) for row in conn.execute(
                f"SELECT * FROM events {where} ORDER BY id"
            ).fetchall()]

    def list_retrieval_audits(self, *, since: float | None = None) -> list[dict[str, Any]]:
        where = "WHERE created_at>=?" if since is not None else ""
        params: tuple[Any, ...] = (float(since),) if since is not None else ()
        with closing(self._connect()) as conn:
            return [dict(row) for row in conn.execute(
                f"SELECT * FROM retrieval_audit {where} ORDER BY id", params
            ).fetchall()]

    def list_retrieval_candidates(self, *, since: float | None = None) -> list[dict[str, Any]]:
        where = "WHERE a.created_at>=?" if since is not None else ""
        params: tuple[Any, ...] = (float(since),) if since is not None else ()
        with closing(self._connect()) as conn:
            return [dict(row) for row in conn.execute(
                f"""
                SELECT c.audit_id,c.event_id,c.score,a.created_at
                FROM retrieval_candidate c JOIN retrieval_audit a ON a.id=c.audit_id
                {where} ORDER BY c.audit_id,c.score DESC
                """,
                params,
            ).fetchall()]

    def list_write_audits(self, *, since: float | None = None) -> list[dict[str, Any]]:
        where = "WHERE created_at>=?" if since is not None else ""
        params: tuple[Any, ...] = (float(since),) if since is not None else ()
        with closing(self._connect()) as conn:
            return [dict(row) for row in conn.execute(
                f"SELECT * FROM write_audit {where} ORDER BY id", params
            ).fetchall()]

    def _connect(self) -> sqlite3.Connection:
        self._validate_root()
        self._validate_regular_or_missing(self.db_path)
        conn = sqlite3.connect(self.db_path, timeout=0.05, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA secure_delete=ON")
        conn.execute("PRAGMA busy_timeout=50")
        return conn

    def _validate_root(self) -> None:
        for ancestor in reversed(self.root.parents):
            if ancestor == ancestor.parent:
                continue
            if ancestor.is_symlink():
                raise RuntimeError(f"ByteMem root ancestor must not be a symlink: {ancestor}")
            if ancestor.exists() and not ancestor.is_dir():
                raise RuntimeError(f"ByteMem root ancestor is not a directory: {ancestor}")
        if self.root.is_symlink():
            raise RuntimeError(f"ByteMem root must not be a symlink: {self.root}")
        if self.root.exists() and not self.root.is_dir():
            raise RuntimeError(f"ByteMem root is not a directory: {self.root}")

    @staticmethod
    def _validate_regular_or_missing(path: Path) -> None:
        if path.is_symlink():
            raise RuntimeError(f"ByteMem managed file must not be a symlink: {path}")
        if path.exists() and not path.is_file():
            raise RuntimeError(f"ByteMem managed path is not a regular file: {path}")

    def _harden_permissions(self) -> None:
        self._validate_root()
        os.chmod(self.root, 0o700)
        for path in (
            self.db_path,
            Path(f"{self.db_path}-wal"),
            Path(f"{self.db_path}-shm"),
            Path(f"{self.db_path}-journal"),
            self.shadow_lock_path,
            self.drop_audit_path,
            self.drop_lock_path,
            self.attempt_lock_path,
            self.attempt_audit_path,
            self.attempt_full_path,
        ):
            if path.exists():
                self._validate_regular_or_missing(path)
                os.chmod(path, 0o600)

    def _audit_without_content(self, action: str, target: str, result: str, source_kind: str) -> None:
        with closing(self._connect()) as conn:
            self._record_write(conn, action, target, result, None, source_kind)
            conn.commit()
        self._harden_permissions()

    def _record_write(
        self,
        conn: sqlite3.Connection,
        action: str,
        target: str,
        result: str,
        event_id: int | None,
        source_kind: str,
    ) -> None:
        conn.execute(
            "INSERT INTO write_audit(created_at,action,target,result,event_id,source_kind) VALUES(?,?,?,?,?,?)",
            (time.time(), action, target, result, event_id, source_kind),
        )
        self._prune_audits(
            conn,
            now=time.time(),
            retention_days=self._retention_days,
            max_rows=self._max_audit_rows,
        )

    @staticmethod
    def _prune_audits(
        conn: sqlite3.Connection,
        *,
        now: float,
        retention_days: int,
        max_rows: int,
    ) -> None:
        cutoff = float(now) - max(1, int(retention_days)) * 86400
        cap = max(1, int(max_rows))
        conn.execute("DELETE FROM retrieval_audit WHERE created_at < ?", (cutoff,))
        conn.execute("DELETE FROM write_audit WHERE created_at < ?", (cutoff,))
        conn.execute(
            "DELETE FROM retrieval_audit WHERE id NOT IN "
            "(SELECT id FROM retrieval_audit ORDER BY id DESC LIMIT ?)",
            (cap,),
        )
        conn.execute(
            "DELETE FROM write_audit WHERE id NOT IN "
            "(SELECT id FROM write_audit ORDER BY id DESC LIMIT ?)",
            (cap,),
        )

    @staticmethod
    def _retry_locked(operation: Any) -> Any:
        delay = 0.005
        for attempt in range(10):
            try:
                return operation()
            except sqlite3.OperationalError as exc:
                if "locked" not in str(exc).casefold() and "busy" not in str(exc).casefold():
                    raise
                if attempt == 9:
                    raise
                time.sleep(delay)
                delay = min(0.1, delay * 2)
        raise AssertionError("unreachable")

    @staticmethod
    def contains_likely_secret(content: str) -> bool:
        text = str(content or "")
        if any(pattern.search(text) for pattern in _SECRET_PATTERNS):
            return True
        for match in _ENTROPY_TOKEN.finditer(text):
            token = match.group(0).rstrip("=")
            classes = sum(
                (
                    any(char.islower() for char in token),
                    any(char.isupper() for char in token),
                    any(char.isdigit() for char in token),
                    any(not char.isalnum() for char in token),
                )
            )
            if classes < 3:
                continue
            counts = {char: token.count(char) for char in set(token)}
            entropy = -sum(
                (count / len(token)) * math.log2(count / len(token))
                for count in counts.values()
            )
            if entropy >= 4.0:
                return True
        return False

    @staticmethod
    def _normalize_content(content: str) -> str:
        text = " ".join(str(content or "").split())
        if not text:
            raise ValueError("content must not be empty")
        if len(text) > 4000:
            raise ValueError("content exceeds 4000 characters")
        return text

    @staticmethod
    def _validate_old_text(old_text: str) -> str:
        needle = str(old_text or "").strip()
        if not needle:
            raise ValueError("old_text must not be empty")
        if len(needle) > 4000:
            raise ValueError("old_text exceeds 4000 characters")
        return needle

    @staticmethod
    def _validate_target(target: str) -> None:
        if target not in _VALID_TARGETS:
            raise ValueError(f"invalid target: {target}")

    @staticmethod
    def _validate_source(source_kind: str) -> str:
        value = str(source_kind or "builtin-mirror")
        if value not in _VALID_SOURCES:
            return "builtin-mirror"
        return value

    @staticmethod
    def _canonical_fingerprint(target: str, content_hashes: Iterable[str]) -> str:
        return hashlib.sha256(
            (
                "bytemem-canonical-v1\0"
                + target
                + "\0"
                + "\0".join(sorted(str(value) for value in content_hashes))
            ).encode("ascii")
        ).hexdigest()

    @staticmethod
    def _content_hash(target: str, content: str) -> str:
        return hashlib.sha256(f"{target}\0{content}".encode("utf-8")).hexdigest()

    @staticmethod
    def _kind(target: str) -> str:
        return "preference" if target == "user" else "fact"

    @staticmethod
    def _bounded(value: float) -> float:
        return max(0.0, min(1.0, float(value)))
