from __future__ import annotations

import hashlib
import fcntl
import math
import os
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

import bytemem.store as store_module
from bytemem.store import ByteMemStore


class ByteMemStoreSecurityTests(unittest.TestCase):
    def test_schema_v2_migration_preserves_historical_candidate_aggregates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "bytemem"
            root.mkdir()
            db = root / "memory.db"
            with sqlite3.connect(db) as conn:
                conn.executescript(
                    """
                    CREATE TABLE events (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        created_at REAL NOT NULL,
                        updated_at REAL NOT NULL,
                        target TEXT NOT NULL,
                        kind TEXT NOT NULL,
                        content TEXT NOT NULL,
                        content_hash TEXT NOT NULL,
                        source_kind TEXT NOT NULL,
                        importance REAL NOT NULL DEFAULT 0.8,
                        confidence REAL NOT NULL DEFAULT 1.0,
                        active INTEGER NOT NULL DEFAULT 1,
                        superseded_by INTEGER,
                        deleted_at REAL
                    );
                    INSERT INTO events(
                        id,created_at,updated_at,target,kind,content,content_hash,
                        source_kind,importance,confidence,active
                    ) VALUES
                        (1,1,1,'memory','memory','valid migration fact one','v2-one','legacy',0.8,1.0,1),
                        (2,1,1,'memory','memory','valid migration fact two','v2-two','legacy',0.8,1.0,1);
                    CREATE TABLE retrieval_audit (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        created_at REAL NOT NULL,
                        result_count INTEGER NOT NULL,
                        rendered_chars INTEGER NOT NULL,
                        latency_ms REAL NOT NULL,
                        outcome TEXT NOT NULL
                    );
                    CREATE TABLE retrieval_candidate (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        audit_id INTEGER NOT NULL,
                        event_id INTEGER NOT NULL,
                        score REAL NOT NULL
                    );
                    PRAGMA user_version=2;
                    """
                )
                audit_id = conn.execute(
                    "INSERT INTO retrieval_audit(created_at,result_count,rendered_chars,latency_ms,outcome) "
                    "VALUES(?,?,?,?,?)",
                    (time.time(), 2, 100, 1.0, "hit"),
                ).lastrowid
                conn.executemany(
                    "INSERT INTO retrieval_candidate(audit_id,event_id,score) VALUES(?,?,?)",
                    [(audit_id, 1, 0.9), (audit_id, 2, 0.2)],
                )
            store = ByteMemStore(root)
            store.initialize()
            audit = store.list_retrieval_audits()[0]
            self.assertEqual(store.schema_version(), 3)
            self.assertEqual(audit["qualified_count"], 1)
            self.assertAlmostEqual(audit["score_sum"], 1.1)

    def test_initialize_hardens_existing_paths_and_schema(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "bytemem"
            root.mkdir(mode=0o777)
            db = root / "memory.db"
            db.touch(mode=0o666)
            store = ByteMemStore(root)

            store.initialize()

            self.assertEqual(stat.S_IMODE(root.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(db.stat().st_mode), 0o600)
            self.assertEqual(store.schema_version(), 3)
            for sidecar in (Path(f"{db}-wal"), Path(f"{db}-shm")):
                if sidecar.exists():
                    self.assertEqual(stat.S_IMODE(sidecar.stat().st_mode), 0o600)

    def test_initialize_rejects_symlink_in_root_ancestor_chain(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            external = base / "external"
            external.mkdir()
            linked = base / "linked"
            linked.symlink_to(external, target_is_directory=True)
            with self.assertRaises(RuntimeError):
                ByteMemStore(linked / "bytemem").initialize()
            self.assertFalse((external / "bytemem").exists())

    def test_initialize_rejects_root_and_database_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            real_root = base / "real"
            real_root.mkdir()
            root_link = base / "bytemem"
            root_link.symlink_to(real_root, target_is_directory=True)
            with self.assertRaises(RuntimeError):
                ByteMemStore(root_link).initialize()

            safe_root = base / "safe"
            safe_root.mkdir()
            target = base / "target.db"
            target.touch()
            (safe_root / "memory.db").symlink_to(target)
            with self.assertRaises(RuntimeError):
                ByteMemStore(safe_root).initialize()


class ByteMemStoreEventTests(unittest.TestCase):
    def test_no_public_unchecked_hard_delete_api(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = ByteMemStore(Path(tmp) / "bytemem")
            self.assertFalse(hasattr(store, "hard_delete"))

    def test_add_is_atomic_and_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = ByteMemStore(Path(tmp) / "bytemem")
            store.initialize()
            first = store.add_event("User prefers concise findings", target="user")
            second = store.add_event("User prefers concise findings", target="user")
            self.assertEqual(first.status, "added")
            self.assertEqual(second.status, "duplicate")
            self.assertEqual(first.event_id, second.event_id)
            self.assertEqual(len(store.list_events()), 1)
            self.assertNotIn("source_session", store.list_events()[0])

    def test_replace_remove_and_secure_forget_erase_supersession_chain(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = ByteMemStore(Path(tmp) / "bytemem")
            store.initialize()
            sentinel = "UNIQUE_FORGET_SENTINEL_48291"
            original = store.add_event(f"{sentinel} old preference", target="user")
            replacement = store.replace_event(
                f"{sentinel} corrected preference",
                target="user",
                old_text="old preference",
            )
            candidates = store.search_candidates('"unique" OR "forget" OR "sentinel"', limit=5)
            store.record_retrieval_audit(
                candidates=candidates,
                rendered_chars=100,
                latency_ms=1.0,
                outcome="hit",
            )

            self.assertTrue(store.hard_delete_checked(
                original.event_id,
                canonical_entries={"memory": set(), "user": set()},
            ))

            self.assertEqual(store.list_events(active_only=False), [])
            self.assertEqual(store.list_retrieval_candidates(), [])
            self.assertFalse(store.hard_delete_checked(
                replacement.event_id,
                canonical_entries={"memory": set(), "user": set()},
            ))
            for managed in (store.db_path, Path(f"{store.db_path}-wal"), Path(f"{store.db_path}-shm")):
                if managed.exists():
                    self.assertNotIn(sentinel.encode(), managed.read_bytes())

    def test_secret_ingress_is_rejected_without_plaintext_or_digest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = ByteMemStore(Path(tmp) / "bytemem")
            store.initialize()
            secrets = (
                "api_key=" + "sk-" + "proj-" + "A" * 48,
                "xoxb-" + "1" * 12 + "-" + "A" * 24,
                "AIza" + "SyD" + "A" * 32,
                "hf_" + "A" * 40,
                "Random credential " + "Ab9vQ2mN" + "7xK4pL8s" + "T1wY6zC3" + "dF0hJ5uR",
                "a1" * 32,
            )

            for secret in secrets:
                added = store.add_event(secret, target="memory")
                replaced = store.replace_event(secret, target="memory", old_text="token from env")
                removed = store.remove_event(target="memory", old_text=secret)
                self.assertEqual(added.status, "rejected-secret")
                self.assertEqual(replaced.status, "rejected-secret")
                self.assertEqual(removed.status, "rejected-secret")

            store.add_event("Service uses a token from env", target="memory")
            for managed in (store.db_path, Path(f"{store.db_path}-wal"), Path(f"{store.db_path}-shm")):
                if managed.exists():
                    raw = managed.read_bytes()
                    for secret in secrets:
                        self.assertNotIn(secret.encode(), raw)

    def test_reconciliation_never_persists_secret_derived_fingerprint(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = ByteMemStore(Path(tmp) / "bytemem")
            store.initialize()
            secret = "xoxb-" + "A" * 48
            secret_fingerprint = hashlib.sha256(secret.encode()).hexdigest()
            result = store.reconcile(
                target="memory",
                entries=[secret],
                fingerprint=secret_fingerprint,
            )
            self.assertEqual(result["rejected-secret"], 1)
            for managed in (store.db_path, Path(f"{store.db_path}-wal"), Path(f"{store.db_path}-shm")):
                if managed.exists():
                    raw = managed.read_bytes()
                    self.assertNotIn(secret.encode(), raw)
                    self.assertNotIn(secret_fingerprint.encode(), raw)

    def test_startup_physically_scrubs_legacy_fingerprint_without_secret_event(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = ByteMemStore(Path(tmp) / "bytemem")
            store.initialize()
            secret = "xoxb-" + "C" * 48
            old_fingerprint = hashlib.sha256(secret.encode()).hexdigest()
            conn = sqlite3.connect(store.db_path)
            try:
                conn.execute(
                    "INSERT INTO canonical_state(target,fingerprint,entry_count,reconciled_at) VALUES(?,?,?,?)",
                    ("memory", old_fingerprint, 0, time.time()),
                )
                conn.commit()
            finally:
                conn.close()
            store.initialize()
            conn = sqlite3.connect(store.db_path)
            try:
                self.assertIsNone(
                    conn.execute(
                        "SELECT fingerprint FROM canonical_state WHERE target='memory'"
                    ).fetchone()
                )
            finally:
                conn.close()
            for managed in (store.db_path, Path(f"{store.db_path}-wal"), Path(f"{store.db_path}-shm")):
                if managed.exists():
                    self.assertNotIn(old_fingerprint.encode(), managed.read_bytes())

    def test_reconciliation_removes_secret_accepted_by_older_detector(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = ByteMemStore(Path(tmp) / "bytemem")
            store.initialize()
            secret = "xoxb-" + "B" * 48
            old_fingerprint = hashlib.sha256(secret.encode()).hexdigest()
            now = time.time()
            conn = sqlite3.connect(store.db_path)
            try:
                conn.execute(
                    """
                    INSERT INTO events(
                        created_at,updated_at,target,kind,content,content_hash,
                        source_kind,importance,confidence,active
                    ) VALUES(?,?,?,?,?,?,?,?,?,1)
                    """,
                    (now, now, "memory", "memory", secret, "old-accepted-hash", "legacy", 0.8, 1.0),
                )
                conn.execute(
                    "INSERT INTO canonical_state(target,fingerprint,entry_count,reconciled_at) VALUES(?,?,?,?)",
                    ("memory", old_fingerprint, 1, now),
                )
                conn.commit()
            finally:
                conn.close()
            store.initialize()
            result = store.reconcile(
                target="memory",
                entries=[secret],
                fingerprint=old_fingerprint,
            )
            self.assertEqual(result["rejected-secret"], 1)
            self.assertEqual(store.list_events(active_only=False), [])
            for managed in (store.db_path, Path(f"{store.db_path}-wal"), Path(f"{store.db_path}-shm")):
                if managed.exists():
                    raw = managed.read_bytes()
                    self.assertNotIn(secret.encode(), raw)
                    self.assertNotIn(old_fingerprint.encode(), raw)

    def test_concurrent_writers_do_not_lose_events(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = ByteMemStore(Path(tmp) / "bytemem")
            store.initialize()
            with ThreadPoolExecutor(max_workers=4) as pool:
                results = list(pool.map(
                    lambda number: store.add_event(f"Concurrent durable fact {number}", target="memory"),
                    range(20),
                ))
            self.assertEqual(sum(result.status == "added" for result in results), 20)
            self.assertEqual(len(store.list_events()), 20)

    def test_retrieval_audit_retention_is_bounded(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = ByteMemStore(Path(tmp) / "bytemem")
            store.initialize()
            event = store.add_event("AtlasService runs locally", target="memory")
            candidate = {**store.list_events()[0], "score": 0.9}
            for _ in range(5):
                store.record_retrieval_audit(
                    candidates=[candidate],
                    rendered_chars=80,
                    latency_ms=2.0,
                    outcome="hit",
                    max_rows=3,
                )
            self.assertEqual(len(store.list_retrieval_audits()), 3)
            self.assertEqual(len(store.list_retrieval_candidates()), 3)

    def test_secure_forget_refuses_active_reader_before_deleting(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = ByteMemStore(Path(tmp) / "bytemem")
            store.initialize()
            event = store.add_event("READER_BLOCKED_FORGET_SENTINEL", target="memory")
            reader = sqlite3.connect(store.db_path)
            reader.execute("BEGIN")
            reader.execute("SELECT content FROM events").fetchall()
            try:
                with self.assertRaises((RuntimeError, sqlite3.OperationalError)):
                    store.hard_delete_checked(
                        event.event_id,
                        canonical_entries={"memory": set(), "user": set()},
                    )
                self.assertEqual(len(store.list_events(active_only=False)), 1)
            finally:
                reader.rollback()
                reader.close()
            self.assertTrue(store.hard_delete_checked(
                event.event_id,
                canonical_entries={"memory": set(), "user": set()},
            ))
            self.assertEqual(store.list_events(active_only=False), [])

    def test_schema_v2_migration_rebuilds_missing_foreign_keys_before_stamping_v3(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = ByteMemStore(Path(tmp) / "bytemem")
            store.initialize()
            event = store.add_event("Migration FK fact", target="memory")
            candidate = {**store.list_events()[0], "score": 0.8}
            audit_id = store.record_retrieval_audit(
                candidates=[candidate],
                rendered_chars=12,
                latency_ms=1.0,
                outcome="hit",
            )
            with sqlite3.connect(store.db_path) as conn:
                conn.execute("PRAGMA foreign_keys=OFF")
                conn.executescript(
                    """
                    DROP TABLE retrieval_candidate;
                    CREATE TABLE retrieval_candidate (
                        audit_id INTEGER NOT NULL,
                        event_id INTEGER NOT NULL,
                        score REAL NOT NULL,
                        PRIMARY KEY (audit_id, event_id)
                    );
                    DROP TABLE write_audit;
                    CREATE TABLE write_audit (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        created_at REAL NOT NULL,
                        action TEXT NOT NULL,
                        target TEXT NOT NULL,
                        result TEXT NOT NULL,
                        event_id INTEGER,
                        source_kind TEXT NOT NULL
                    );
                    """
                )
                conn.executemany(
                    "INSERT INTO retrieval_candidate(audit_id,event_id,score) VALUES(?,?,?)",
                    [(audit_id, event.event_id, 0.8), (999999, event.event_id, 0.7), (audit_id, 999999, 0.6)],
                )
                conn.executemany(
                    "INSERT INTO write_audit(created_at,action,target,result,event_id,source_kind) VALUES(?,?,?,?,?,?)",
                    [
                        (time.time(), "add", "memory", "added", event.event_id, "legacy"),
                        (time.time(), "add", "memory", "added", 999999, "legacy"),
                    ],
                )
                conn.execute("PRAGMA user_version=2")

            store.initialize()
            with sqlite3.connect(store.db_path) as conn:
                candidate_fks = {
                    (row[2], row[3], row[4], row[6])
                    for row in conn.execute("PRAGMA foreign_key_list(retrieval_candidate)")
                }
                write_fks = {
                    (row[2], row[3], row[4], row[6])
                    for row in conn.execute("PRAGMA foreign_key_list(write_audit)")
                }
                self.assertEqual(
                    candidate_fks,
                    {
                        ("retrieval_audit", "audit_id", "id", "CASCADE"),
                        ("events", "event_id", "id", "CASCADE"),
                    },
                )
                self.assertEqual(write_fks, {("events", "event_id", "id", "CASCADE")})
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM retrieval_candidate").fetchone()[0], 1)
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM write_audit").fetchone()[0], 1)
                self.assertEqual(conn.execute("PRAGMA foreign_key_check").fetchall(), [])
                conn.execute("PRAGMA foreign_keys=ON")
                conn.execute("DELETE FROM events WHERE id=?", (event.event_id,))
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM retrieval_candidate").fetchone()[0], 0)
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM write_audit").fetchone()[0], 0)
            self.assertEqual(store.schema_version(), 3)

    def test_schema_v2_migration_resumes_partial_alter_and_cleans_orphans(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = ByteMemStore(Path(tmp) / "bytemem")
            store.initialize()
            store.add_event("Migration fact", target="memory")
            candidate = {**store.list_events()[0], "score": 0.7}
            audit_id = store.record_retrieval_audit(
                candidates=[candidate],
                rendered_chars=10,
                latency_ms=1.0,
                outcome="hit",
            )
            with sqlite3.connect(store.db_path) as conn:
                conn.execute("PRAGMA foreign_keys=OFF")
                conn.execute("ALTER TABLE retrieval_audit DROP COLUMN score_sum")
                conn.execute(f"PRAGMA user_version=2")
                conn.execute(
                    "INSERT INTO retrieval_candidate(audit_id,event_id,score) VALUES(?,?,?)",
                    (audit_id, 999999, 0.95),
                )
            store.initialize()
            with sqlite3.connect(store.db_path) as conn:
                columns = {row[1] for row in conn.execute("PRAGMA table_info(retrieval_audit)")}
                self.assertIn("qualified_count", columns)
                self.assertIn("score_sum", columns)
                row = conn.execute(
                    "SELECT qualified_count,score_sum FROM retrieval_audit WHERE id=?",
                    (audit_id,),
                ).fetchone()
                self.assertEqual(row[0], 1)
                self.assertAlmostEqual(row[1], 0.7)
                self.assertEqual(conn.execute("PRAGMA foreign_key_check").fetchall(), [])
            self.assertEqual(store.schema_version(), 3)

    def test_reconciliation_uses_configured_retention_without_shortening_it(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = ByteMemStore(Path(tmp) / "bytemem")
            store.initialize(retention_days=90, max_rows=100)
            store.add_event("Long retention fact", target="memory")
            with sqlite3.connect(store.db_path) as conn:
                conn.execute("UPDATE write_audit SET created_at=?", (time.time() - 40 * 86400,))
            store.reconcile(
                target="memory",
                entries=["Long retention fact"],
                fingerprint="new-canonical-snapshot",
            )
            audits = store.list_write_audits()
            self.assertTrue(any(row["created_at"] < time.time() - 39 * 86400 for row in audits))

    def test_scalar_and_nonfinite_legacy_drop_json_recovers_new_error(self) -> None:
        corrupt_payloads = (
            b"null",
            b"1",
            b'"scalar"',
            b"{}",
            b"NaN",
            b'[1,-1,0,NaN,Infinity,"bad",null]',
            b"[" + b"9" * 400 + b"]",
            b"[" * 1100 + b"0" + b"]" * 1100,
        )
        for payload in corrupt_payloads:
            with self.subTest(payload=payload), tempfile.TemporaryDirectory() as tmp:
                store = ByteMemStore(Path(tmp) / "bytemem")
                store.initialize(max_rows=100)
                store.drop_audit_path.write_bytes(payload)
                store.drop_audit_path.chmod(0o600)
                store.record_dropped_evaluation()
                values = store.list_dropped_evaluations()
                self.assertEqual(len(values), 1)
                self.assertTrue(math.isfinite(values[0]))
                self.assertGreater(values[0], 0)

    def test_truncated_drop_ring_recovers_without_losing_new_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = ByteMemStore(Path(tmp) / "bytemem")
            store.initialize(max_rows=100)
            store.drop_audit_path.write_bytes(
                b"BYTDROP1" + (0).to_bytes(8, "big") + (100).to_bytes(4, "big") + b"\0" * 4
            )
            store.drop_audit_path.chmod(0o600)
            store.record_dropped_evaluation()
            self.assertEqual(len(store.list_dropped_evaluations()), 1)

    def test_first_drop_publication_fsyncs_parent_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = ByteMemStore(Path(tmp) / "bytemem")
            store.initialize(max_rows=100)
            with patch("bytemem.store._fsync_directory") as sync_directory:
                store.record_dropped_evaluation()
            sync_directory.assert_called_with(store.root)

    def test_existing_drop_update_holds_lock_through_data_sync(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = ByteMemStore(Path(tmp) / "bytemem")
            store.initialize(max_rows=100)
            store.record_dropped_evaluation()
            real_sync = os.fdatasync if hasattr(os, "fdatasync") else os.fsync
            observed_locked = False

            def inspect_sync(fd: int) -> None:
                nonlocal observed_locked
                probe = os.open(store.drop_lock_path, os.O_RDWR)
                try:
                    with self.assertRaises(BlockingIOError):
                        fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    observed_locked = True
                finally:
                    os.close(probe)
                real_sync(fd)

            target = "bytemem.store.os.fdatasync" if hasattr(os, "fdatasync") else "bytemem.store.os.fsync"
            with patch(target, side_effect=inspect_sync):
                store.record_dropped_evaluation()
            self.assertTrue(observed_locked)

    def test_recent_drop_latch_suppresses_fsync_but_expiry_refreshes_it(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = ByteMemStore(Path(tmp) / "bytemem")
            store.initialize(retention_days=1, max_rows=100)
            store.record_dropped_evaluation(latch=True)
            first = store.drop_audit_path.read_bytes()
            store.record_dropped_evaluation(latch=True)
            self.assertEqual(store.drop_audit_path.read_bytes(), first)

            store._write_drop_timestamps(
                [time.time() - 2 * 86400],
                row_cap=100,
            )
            store.record_dropped_evaluation(latch=True)
            refreshed = store.list_dropped_evaluations(since=time.time() - 86400)
            self.assertEqual(len(refreshed), 1)
            self.assertGreater(refreshed[0], time.time() - 60)

    def test_attempt_marker_handles_short_writes_durably(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = ByteMemStore(Path(tmp) / "bytemem")
            store.initialize(retention_days=1, max_rows=100)
            real_write = os.write

            def short_write(fd: int, payload: bytes | memoryview) -> int:
                return real_write(fd, bytes(payload)[:7])

            with patch("bytemem.store.os.write", side_effect=short_write):
                ticket = store.record_pending_evaluation()
            self.assertEqual(
                [row["ticket"] for row in store.list_pending_evaluations()],
                [ticket],
            )
            self.assertEqual(store.list_dropped_evaluations(), [])

    def test_malformed_attempt_evidence_recovers_as_durable_error(self) -> None:
        payloads = (
            b"CORRUPT NONEMPTY ATTEMPT EVIDENCE\n",
            b"X " + b"a" * 32 + b" 1.000000\n",
            b"P short 1.000000\n",
            b"P " + b"a" * 32 + b" nan\n",
            b"P " + b"a" * 32 + b" -1\n",
            b"P " + b"a" * 32 + b" 1.000000",
            b"\xff\n",
            b"Z" * (64 * 1024 + 1),
        )
        for payload in payloads:
            with self.subTest(length=len(payload), prefix=payload[:8]):
                with tempfile.TemporaryDirectory() as tmp:
                    store = ByteMemStore(Path(tmp) / "bytemem")
                    store.initialize(retention_days=1, max_rows=100)
                    store.attempt_audit_path.write_bytes(payload)
                    store.attempt_audit_path.chmod(0o600)
                    store.initialize(retention_days=1, max_rows=100)
                    self.assertEqual(len(store.list_pending_evaluations()), 1)
                    self.assertGreaterEqual(len(store.list_dropped_evaluations()), 1)
                    self.assertNotEqual(store.attempt_audit_path.read_bytes(), b"")

    def test_corrupt_capacity_marker_recovers_as_durable_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = ByteMemStore(Path(tmp) / "bytemem")
            store.initialize(retention_days=1, max_rows=100)
            store.attempt_full_path.write_bytes(b"CORRUPT\n")
            store.attempt_full_path.chmod(0o600)
            store.initialize(retention_days=1, max_rows=100)
            self.assertFalse(store.attempt_full_path.exists())
            self.assertGreaterEqual(len(store.list_dropped_evaluations()), 1)

    def test_unsafe_capacity_marker_mode_becomes_durable_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = ByteMemStore(Path(tmp) / "bytemem")
            store.initialize(retention_days=1, max_rows=100)
            for _index in range(100):
                self.assertIsNotNone(store.record_pending_evaluation())
            store.attempt_full_path.chmod(0o644)
            store.initialize(retention_days=1, max_rows=100)
            self.assertEqual(stat.S_IMODE(store.attempt_full_path.stat().st_mode), 0o600)
            self.assertEqual(len(store.list_pending_evaluations()), 100)
            self.assertGreaterEqual(len(store.list_dropped_evaluations()), 1)

    def test_first_attempt_publication_fsyncs_parent_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = ByteMemStore(Path(tmp) / "bytemem")
            store.initialize(retention_days=1, max_rows=100)
            calls: list[Path] = []
            real_fsync_directory = store_module._fsync_directory

            def tracked_fsync(path: Path) -> None:
                calls.append(path)
                real_fsync_directory(path)

            with patch("bytemem.store._fsync_directory", side_effect=tracked_fsync):
                self.assertIsNotNone(store.record_pending_evaluation())
            self.assertIn(store.root, calls)

    def test_attempt_journal_enforces_configured_bounds_on_each_write(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = ByteMemStore(Path(tmp) / "bytemem")
            store.initialize(retention_days=1, max_rows=100)
            tickets = [store.record_pending_evaluation() for _ in range(151)]
            pending = store.list_pending_evaluations()
            self.assertEqual(len(pending), 100)
            self.assertEqual(len(store.attempt_audit_path.read_text().splitlines()), 100)
            self.assertEqual(len(store.list_dropped_evaluations()), 1)
            for ticket in tickets:
                store.resolve_pending_evaluation(ticket)
            self.assertEqual(store.list_pending_evaluations(), [])
            self.assertEqual(store.attempt_audit_path.read_text(), "")
            self.assertEqual(len(store.list_dropped_evaluations()), 1)

    def test_cross_process_resolution_invalidates_full_count_and_burst_cache(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = ByteMemStore(Path(tmp) / "bytemem")
            store.initialize(retention_days=1, max_rows=100)
            tickets = []
            for _index in range(100):
                ticket = store.record_pending_evaluation()
                self.assertIsNotNone(ticket)
                tickets.append(str(ticket))
            self.assertIsNone(store.record_pending_evaluation())
            self.assertEqual(len(store.list_dropped_evaluations()), 1)
            script = (
                "import sys; from bytemem.store import ByteMemStore; "
                "store=ByteMemStore(sys.argv[1]); "
                "store.initialize(retention_days=1,max_rows=100); "
                "store.resolve_pending_evaluation(sys.argv[2]); "
                "print(len(store.list_pending_evaluations()), store.attempt_full_path.exists())"
            )
            output = subprocess.check_output(
                [sys.executable, "-c", script, str(store.root), tickets[0]],
                text=True,
            ).strip()
            self.assertEqual(output, "99 False")
            self.assertFalse(store.attempt_full_path.exists())
            replacement = store.record_pending_evaluation()
            self.assertIsNotNone(replacement)
            self.assertEqual(len(store.list_pending_evaluations()), 100)
            self.assertTrue(store.attempt_full_path.is_file())
            self.assertEqual(len(store.list_dropped_evaluations()), 1)

    def test_configured_retention_is_enforced_during_writes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = ByteMemStore(Path(tmp) / "bytemem")
            store.initialize(retention_days=1, max_rows=2)
            store.add_event("Retention fact one", target="memory")
            store.add_event("Retention fact two", target="memory")
            store.add_event("Retention fact three", target="memory")
            self.assertEqual(len(store.list_write_audits()), 2)
            with sqlite3.connect(store.db_path) as conn:
                conn.execute(
                    "UPDATE write_audit SET created_at=? WHERE id=(SELECT MIN(id) FROM write_audit)",
                    (time.time() - 2 * 86400,),
                )
            store.add_event("Retention fact four", target="memory")
            audits = store.list_write_audits()
            self.assertEqual(len(audits), 2)
            self.assertTrue(all(row["created_at"] >= time.time() - 86400 for row in audits))

    def test_write_audit_retention_and_noop_reconciliation_are_bounded(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = ByteMemStore(Path(tmp) / "bytemem")
            store.initialize()
            for _ in range(25):
                store.reconcile(target="memory", entries=["Stable fact"], fingerprint="same")
            self.assertEqual(len(store.list_write_audits()), 1)
            for number in range(10):
                store.add_event(f"Audit fact {number}", target="memory")
            store.maintain(max_rows=3)
            self.assertEqual(len(store.list_write_audits()), 3)


if __name__ == "__main__":
    unittest.main()
