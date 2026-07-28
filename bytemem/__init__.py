"""ByteMem: local, shadow-only recall evaluator for Hermes."""

from __future__ import annotations

import hashlib
import hmac
import logging
import os
import threading
import time
from collections import OrderedDict, deque
from pathlib import Path
from typing import Any

from agent.memory_provider import MemoryProvider

from .canonical import reconcile_canonical
from .config import load_config, save_config, scope_digest, write_private_key
from .retrieval import ByteMemRetriever
from .store import ByteMemStore

logger = logging.getLogger(__name__)


class ByteMemProvider(MemoryProvider):
    """Mirror curated memory and measure recall without injecting model context."""

    def __init__(self) -> None:
        self._store: ByteMemStore | None = None
        self._retriever: ByteMemRetriever | None = None
        self._config: dict[str, Any] = {}
        self._session_id = ""
        self._root: Path | None = None
        self._hermes_home: Path | None = None
        self._eligible = False
        self._dedup_key = os.urandom(32)
        self._seen: OrderedDict[bytes, None] = OrderedDict()
        self._pending_attempts: dict[bytes, deque[str]] = {}
        self._pending_lock = threading.Lock()

    @property
    def name(self) -> str:
        return "bytemem"

    def is_available(self) -> bool:
        return True

    def initialize(self, session_id: str, **kwargs: Any) -> None:
        self._hermes_home = Path(str(kwargs.get("hermes_home") or "~/.hermes")).expanduser()
        self._root = self._hermes_home / "bytemem"
        self._store = ByteMemStore(self._root)
        self._store.validate_paths()
        self._config = load_config(self._root)
        with self._store.shadow_lock():
            self._store.initialize(
                retention_days=int(self._config["audit_retention_days"]),
                max_rows=int(self._config["audit_max_rows"]),
            )
        self._session_id = str(session_id or "")
        context = str(kwargs.get("agent_context") or "primary").casefold()
        platform = str(kwargs.get("platform") or "").casefold()
        user_id = str(kwargs.get("user_id") or "")
        chat_id = str(kwargs.get("chat_id") or "")
        chat_type = str(kwargs.get("chat_type") or "").casefold()
        disallowed = context in {"cron", "flush", "subagent"} or platform in {"cron", "flush"}
        allowed_scopes = set(self._config.get("allowed_scopes", []))
        digest = scope_digest(self._root, platform, user_id, chat_id) if platform and user_id and chat_id else ""
        self._eligible = bool(
            not disallowed
            and context == "primary"
            and platform == "discord"
            and chat_type == "dm"
            and digest in allowed_scopes
        )
        self._retriever = ByteMemRetriever(
            self._store,
            max_results=int(self._config["max_results"]),
            max_chars=int(self._config["max_chars"]),
        )

    def system_prompt_block(self) -> str:
        return ""

    def prefetch(self, query: str, *, session_id: str = "") -> str:
        # Hard shadow invariant: never inject ByteMem content into an API call.
        if self._eligible and query and self._store is not None:
            digest = self._query_digest(query, session_id)
            ticket: str | None = None
            try:
                ticket = self._store.record_pending_evaluation()
            except Exception:
                try:
                    self._store.record_dropped_evaluation(
                        retention_days=int(self._config["audit_retention_days"]),
                        max_rows=int(self._config["audit_max_rows"]),
                    )
                except Exception:
                    pass
                logger.debug("ByteMem attempt marker write failed", exc_info=False)
            with self._pending_lock:
                # Empty is a fail-observable sentinel: queue_prefetch must not
                # evaluate an attempt whose durable marker could not be written.
                self._pending_attempts.setdefault(digest, deque()).append(ticket or "")
        return ""

    def _query_digest(self, query: str, session_id: str) -> bytes:
        scope = str(session_id or self._session_id)
        return hmac.new(
            self._dedup_key,
            f"{scope}\0{query}".encode("utf-8", errors="replace"),
            hashlib.sha256,
        ).digest()

    def _pop_attempt(self, digest: bytes) -> str | None:
        with self._pending_lock:
            tickets = self._pending_attempts.get(digest)
            if not tickets:
                return None
            ticket = tickets.popleft()
            if not tickets:
                self._pending_attempts.pop(digest, None)
            return ticket

    def queue_prefetch(self, query: str, *, session_id: str = "") -> None:
        if not self._eligible or not query or self._store is None or self._retriever is None:
            return
        digest = self._query_digest(query, session_id)
        ticket = self._pop_attempt(digest)
        if ticket == "":
            return
        if digest in self._seen:
            try:
                self._store.resolve_pending_evaluation(ticket)
            except Exception:
                pass
            return
        self._seen[digest] = None
        if len(self._seen) > 2048:
            self._seen.popitem(last=False)

        completed = False
        dropped_recorded = False
        try:
            started = time.perf_counter()
            candidates: list[dict[str, Any]] = []
            rendered_chars = 0
            outcome = "miss"
            try:
                if self._hermes_home is not None:
                    reconcile_canonical(self._hermes_home, self._store)
                with self._store.shadow_lock():
                    result = self._retriever.retrieve(query)
                    candidates = result.candidates
                    rendered_chars = len(result.rendered)
                    outcome = "hit" if candidates else "miss"
                    latency_ms = (time.perf_counter() - started) * 1000.0
                    self._store.record_retrieval_audit(
                        candidates=candidates,
                        rendered_chars=rendered_chars,
                        latency_ms=latency_ms,
                        outcome=outcome,
                        retention_days=int(self._config["audit_retention_days"]),
                        max_rows=int(self._config["audit_max_rows"]),
                    )
            except Exception:
                # Never include query or exception details in gateway logs.
                outcome = "error"
                latency_ms = (time.perf_counter() - started) * 1000.0
                self._store.record_retrieval_audit(
                    candidates=[],
                    rendered_chars=0,
                    latency_ms=latency_ms,
                    outcome=outcome,
                    retention_days=int(self._config["audit_retention_days"]),
                    max_rows=int(self._config["audit_max_rows"]),
                )
            completed = True
        except Exception:
            try:
                self._store.record_dropped_evaluation(
                    retention_days=int(self._config["audit_retention_days"]),
                    max_rows=int(self._config["audit_max_rows"]),
                )
                dropped_recorded = True
            except Exception:
                pass
            logger.debug("ByteMem shadow metric write failed", exc_info=False)
        finally:
            if completed or dropped_recorded:
                try:
                    self._store.resolve_pending_evaluation(ticket)
                except Exception:
                    pass

    def sync_turn(
        self,
        user_content: str,
        assistant_content: str,
        *,
        session_id: str = "",
        messages: list[dict[str, Any]] | None = None,
    ) -> None:
        return None

    def on_turn_start(self, turn_number: int, message: str, **kwargs: Any) -> None:
        return None

    def on_session_end(self, messages: list[dict[str, Any]]) -> None:
        return None

    def on_pre_compress(self, messages: list[dict[str, Any]]) -> str:
        return ""

    def on_delegation(
        self,
        task: str,
        result: str,
        *,
        child_session_id: str = "",
        **kwargs: Any,
    ) -> None:
        return None

    def get_tool_schemas(self) -> list[dict[str, Any]]:
        return []

    def on_memory_write(
        self,
        action: str,
        target: str,
        content: str,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        if not self._eligible or self._store is None or target not in {"memory", "user"}:
            return
        meta = metadata or {}
        try:
            if action == "add":
                self._store.add_event(content, target=target, source_kind="builtin-mirror")
            elif action == "replace" and meta.get("old_text"):
                self._store.replace_event(
                    content,
                    target=target,
                    old_text=str(meta["old_text"]),
                    source_kind="builtin-mirror",
                )
            elif action == "remove" and meta.get("old_text"):
                self._store.remove_event(
                    target=target,
                    old_text=str(meta["old_text"]),
                    source_kind="builtin-mirror",
                )
        except Exception:
            logger.debug("ByteMem curated-memory mirror failed", exc_info=False)

    def on_session_switch(
        self,
        new_session_id: str,
        *,
        parent_session_id: str = "",
        reset: bool = False,
        rewound: bool = False,
        **kwargs: Any,
    ) -> None:
        self._session_id = str(new_session_id or self._session_id)
        if reset or rewound:
            self._seen.clear()

    def get_config_schema(self) -> list[dict[str, Any]]:
        return [
            {"key": "max_results", "description": "Maximum shadow candidates", "default": "8"},
            {"key": "max_chars", "description": "Prospective context character budget", "default": "6000"},
            {"key": "audit_retention_days", "description": "Aggregate metric retention", "default": "30"},
            {"key": "audit_max_rows", "description": "Maximum metric rows", "default": "5000"},
        ]

    def save_config(self, values: dict[str, Any], hermes_home: str) -> None:
        root = Path(hermes_home).expanduser() / "bytemem"
        existing = load_config(root)
        existing.update(values)
        save_config(root, existing)

    def shutdown(self) -> None:
        self._seen.clear()
        self._retriever = None
        self._store = None


def register(ctx: Any) -> None:
    ctx.register_memory_provider(ByteMemProvider())


__all__ = ["ByteMemProvider", "ByteMemStore", "register"]
