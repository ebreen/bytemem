from __future__ import annotations

import json
import sqlite3
import stat
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

from agent.memory_manager import MemoryManager
from bytemem import ByteMemProvider
from bytemem.cli import make_report
from bytemem.config import authorize_scope, load_config, save_config
from bytemem.store import ByteMemStore


class ByteMemProviderTests(unittest.TestCase):
    def _home(self, tmp: str, *, authorized: bool = True) -> Path:
        home = Path(tmp) / ".hermes"
        (home / "memories").mkdir(parents=True)
        (home / "memories" / "MEMORY.md").write_text("AtlasService runs locally\n", encoding="utf-8")
        (home / "memories" / "USER.md").write_text("User values privacy\n", encoding="utf-8")
        save_config(home / "bytemem", {})
        if authorized:
            authorize_scope(home / "bytemem", "discord", "owner-1", "chat-1")
        return home

    def _provider(
        self,
        home: Path,
        *,
        user_id: str = "owner-1",
        chat_id: str = "chat-1",
        chat_type: str = "dm",
        context: str = "primary",
    ) -> ByteMemProvider:
        provider = ByteMemProvider()
        provider.initialize(
            "session-1",
            hermes_home=str(home),
            platform="discord",
            user_id=user_id,
            chat_id=chat_id,
            chat_type=chat_type,
            agent_context=context,
        )
        return provider

    def test_provider_rejects_symlinked_data_root_before_key_creation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            home = base / ".hermes"
            (home / "memories").mkdir(parents=True)
            (home / "memories" / "MEMORY.md").write_text("Safe fact\n", encoding="utf-8")
            (home / "memories" / "USER.md").write_text("", encoding="utf-8")
            external = base / "external"
            external.mkdir(mode=0o755)
            (home / "bytemem").symlink_to(external, target_is_directory=True)
            provider = ByteMemProvider()
            with self.assertRaises(RuntimeError):
                provider.initialize(
                    "bad-root",
                    hermes_home=str(home),
                    platform="discord",
                    user_id="owner-1",
                    chat_id="chat-1",
                    chat_type="dm",
                    agent_context="primary",
                )
            self.assertFalse((external / "scope.key").exists())
            self.assertEqual(external.stat().st_mode & 0o777, 0o755)

    def test_provider_hardens_existing_private_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = self._home(tmp)
            config_path = home / "bytemem" / "config.json"
            config_path.chmod(0o644)
            self._provider(home)
            self.assertEqual(config_path.stat().st_mode & 0o777, 0o600)

    def test_provider_startup_enforces_configured_retention_for_all_audits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = self._home(tmp)
            root = home / "bytemem"
            store = ByteMemStore(root)
            store.initialize()
            store.add_event("Old retention fact", target="memory")
            store.record_retrieval_audit(
                candidates=[], rendered_chars=0, latency_ms=1.0, outcome="miss"
            )
            store.record_dropped_evaluation()
            old = time.time() - 2 * 86400
            with sqlite3.connect(store.db_path) as conn:
                conn.execute("UPDATE write_audit SET created_at=?", (old,))
                conn.execute("UPDATE retrieval_audit SET created_at=?", (old,))
            store.drop_audit_path.write_text(json.dumps([old]), encoding="utf-8")
            store.drop_audit_path.chmod(0o600)
            config = load_config(root)
            config["audit_retention_days"] = 1
            save_config(root, config)

            provider = self._provider(home)
            self.assertEqual(provider._store.list_write_audits(), [])
            self.assertEqual(provider._store.list_retrieval_audits(), [])
            self.assertEqual(provider._store.list_dropped_evaluations(), [])

    def test_shadow_invariant_has_no_active_or_prompt_injection_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = self._home(tmp)
            # Tamper with config; loader must still fail closed to shadow.
            config_path = home / "bytemem" / "config.json"
            config = json.loads(config_path.read_text())
            config["mode"] = "active"
            config_path.write_text(json.dumps(config), encoding="utf-8")
            provider = self._provider(home)

            self.assertEqual(provider.prefetch("AtlasService local", session_id="session-1"), "")
            self.assertEqual(provider.system_prompt_block(), "")
            self.assertEqual(provider.get_tool_schemas(), [])
            self.assertEqual(provider._store.list_retrieval_audits(), [])

            provider.queue_prefetch("AtlasService local", session_id="session-1")
            self.assertEqual(len(provider._store.list_retrieval_audits()), 1)
            self.assertEqual(provider.prefetch("AtlasService local", session_id="session-1"), "")

    def test_scope_isolation_skips_other_users_and_non_primary_contexts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = self._home(tmp)
            for user_id, chat_id, chat_type, context in (
                ("other-user", "chat-1", "dm", "primary"),
                ("owner-1", "other-chat", "dm", "primary"),
                ("owner-1", "chat-1", "group", "primary"),
                ("owner-1", "chat-1", "dm", "cron"),
            ):
                provider = self._provider(
                    home,
                    user_id=user_id,
                    chat_id=chat_id,
                    chat_type=chat_type,
                    context=context,
                )
                provider.on_memory_write("add", "user", "User prefers blue", {})
                provider.queue_prefetch("Which color?", session_id="session-x")
            provider = self._provider(home)
            self.assertNotIn("User prefers blue", [row["content"] for row in provider._store.list_events()])
            self.assertEqual(provider._store.list_retrieval_audits(), [])

    def test_synchronous_prefetch_persists_privacy_safe_pending_attempt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = self._home(tmp)
            provider = self._provider(home)
            sentinel = "CANCELED_QUERY_SENTINEL_918273 AtlasService"
            self.assertEqual(provider.prefetch(sentinel, session_id="RAW_CANCEL_SESSION"), "")
            pending = provider._store.list_pending_evaluations()
            self.assertEqual(len(pending), 1)
            raw = provider._store.attempt_audit_path.read_bytes()
            self.assertNotIn(sentinel.encode(), raw)
            self.assertNotIn(b"RAW_CANCEL_SESSION", raw)
            self.assertNotIn(b"owner-1", raw)
            report = make_report(provider._store, hermes_home=home, days=14)
            self.assertEqual(report["retrievals"]["canceled_or_unstarted_evaluations"], 1)
            self.assertEqual(report["retrievals"]["errors"], 1)

    def test_synchronous_prefetch_times_out_attempt_lock_and_records_drop(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = self._home(tmp)
            provider = self._provider(home)
            ready = threading.Event()

            def hold_attempt_lock() -> None:
                with provider._store.shadow_lock():
                    with provider._store._attempt_lock():
                        ready.set()
                        time.sleep(0.25)

            thread = threading.Thread(target=hold_attempt_lock)
            thread.start()
            self.assertTrue(ready.wait(1.0))
            started = time.perf_counter()
            self.assertEqual(provider.prefetch("AtlasService", session_id="blocked-attempt"), "")
            elapsed = time.perf_counter() - started
            self.assertLess(elapsed, 0.05)
            self.assertEqual(provider._store.list_pending_evaluations(), [])
            self.assertEqual(len(provider._store.list_dropped_evaluations()), 1)
            thread.join(timeout=1.0)
            provider.queue_prefetch("AtlasService", session_id="blocked-attempt")
            self.assertEqual(provider._store.list_retrieval_audits(), [])

    def test_pending_attempts_use_a_conservative_internal_cap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = self._home(tmp)
            provider = self._provider(home)
            for index in range(151):
                provider.prefetch(f"AtlasService attempt {index}", session_id=f"attempt-{index}")
            self.assertEqual(len(provider._store.list_pending_evaluations()), 100)
            self.assertEqual(len(provider._store.list_dropped_evaluations()), 1)

    def test_seeded_attempt_cap_has_bounded_concurrent_prefetch_latency(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = self._home(tmp)
            providers = [self._provider(home) for _ in range(8)]
            for _ in range(100):
                self.assertIsNotNone(providers[0]._store.record_pending_evaluation())

            def invoke(index: int) -> tuple[float, str]:
                started = time.perf_counter()
                result = providers[index % len(providers)].prefetch(
                    f"saturated query {index}",
                    session_id=f"saturated-{index}",
                )
                return (time.perf_counter() - started) * 1000.0, result

            with ThreadPoolExecutor(max_workers=8) as pool:
                rows = list(pool.map(invoke, range(250)))
            latencies = sorted(row[0] for row in rows)
            p95 = latencies[min(len(latencies) - 1, int(len(latencies) * 0.95))]
            self.assertTrue(all(row[1] == "" for row in rows))
            self.assertLess(p95, 100.0)
            self.assertEqual(len(providers[0]._store.list_pending_evaluations()), 100)
            drop_latches = len(providers[0]._store.list_dropped_evaluations())
            self.assertGreaterEqual(drop_latches, 1)
            self.assertLessEqual(drop_latches, 8)
            for provider in providers:
                provider.shutdown()

    def test_recent_saturation_latch_bypasses_attempt_file_convoy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = self._home(tmp)
            provider = self._provider(home)
            for _ in range(100):
                self.assertIsNotNone(provider._store.record_pending_evaluation())
            self.assertEqual(provider.prefetch("first overflow", session_id="overflow-0"), "")
            with patch.object(provider._store, "_attempt_lock", wraps=provider._store._attempt_lock) as lock_call:
                for index in range(50):
                    self.assertEqual(
                        provider.prefetch(f"cached overflow {index}", session_id=f"overflow-{index + 1}"),
                        "",
                    )
            lock_call.assert_not_called()

    def test_250_simultaneous_saturated_calls_converge_on_one_latch_leader(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = self._home(tmp)
            providers = [self._provider(home) for _index in range(8)]
            tickets = []
            for _index in range(100):
                ticket = providers[0]._store.record_pending_evaluation()
                self.assertIsNotNone(ticket)
                tickets.append(ticket)
            full_marker = providers[0]._store.attempt_full_path
            self.assertEqual(full_marker.read_bytes(), b"BYTFULL1\n")
            self.assertEqual(stat.S_IMODE(full_marker.stat().st_mode), 0o600)

            import bytemem.store as store_module

            with store_module._SATURATION_GUARD:
                store_module._SATURATION_UNTIL.clear()
                store_module._PENDING_COUNTS.clear()
                store_module._SATURATION_INFLIGHT.clear()
                store_module._MARKER_IDENTITIES.clear()
                store_module._MARKER_PROBES.clear()
            attempt_lock_calls = 0
            marker_probe_calls = 0
            original_attempt_lock = ByteMemStore._attempt_lock
            original_marker_state = ByteMemStore._attempt_full_marker_state

            @contextmanager
            def counted_attempt_lock(store: ByteMemStore, *args: object, **kwargs: object):
                nonlocal attempt_lock_calls
                attempt_lock_calls += 1
                with original_attempt_lock(store, *args, **kwargs):
                    yield

            def counted_marker_state(store: ByteMemStore) -> str:
                nonlocal marker_probe_calls
                marker_probe_calls += 1
                return original_marker_state(store)

            barrier = threading.Barrier(250)

            def invoke(index: int) -> tuple[str, float]:
                barrier.wait(timeout=10)
                started = time.perf_counter()
                result = providers[index % len(providers)].prefetch(
                    f"simultaneous-{index}", session_id=f"sim-session-{index}"
                )
                return result, (time.perf_counter() - started) * 1000.0

            try:
                with patch.object(
                    ByteMemStore, "_attempt_lock", counted_attempt_lock
                ), patch.object(
                    ByteMemStore, "_attempt_full_marker_state", counted_marker_state
                ):
                    with ThreadPoolExecutor(max_workers=250) as pool:
                        results = list(pool.map(invoke, range(250)))
                elapsed = sorted(value for _result, value in results)
                nearest_rank_p95 = elapsed[237]
                self.assertTrue(all(result == "" for result, _value in results))
                self.assertEqual(attempt_lock_calls, 0)
                self.assertEqual(marker_probe_calls, 1)
                self.assertLess(nearest_rank_p95, 100.0, elapsed)
                self.assertGreaterEqual(
                    len(providers[0]._store.list_dropped_evaluations(since=time.time() - 60)),
                    1,
                )
                providers[0]._store.resolve_pending_evaluation(tickets[0])
                self.assertFalse(full_marker.exists())
            finally:
                for provider in providers:
                    provider.shutdown()

    def test_memory_manager_shutdown_cancellation_remains_accounted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = self._home(tmp)
            provider = self._provider(home)
            store = provider._store
            manager = MemoryManager()
            manager.add_provider(provider)
            release_worker = threading.Event()
            manager._submit_background(lambda: release_worker.wait(1.0))
            self.assertEqual(manager.prefetch_all("AtlasService", session_id="cancel-session"), "")
            manager.queue_prefetch_all("AtlasService", session_id="cancel-session")
            with patch("agent.memory_manager._SYNC_DRAIN_TIMEOUT_S", 0.05):
                manager.shutdown_all()
            release_worker.set()
            self.assertEqual(store.list_retrieval_audits(), [])
            pending = store.list_pending_evaluations()
            self.assertEqual(len(pending), 1)
            report = make_report(store, hermes_home=home, days=14)
            self.assertEqual(report["retrievals"]["canceled_or_unstarted_evaluations"], 1)
            self.assertEqual(report["retrievals"]["errors"], 1)

    def test_queued_and_deduplicated_attempts_are_resolved(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = self._home(tmp)
            provider = self._provider(home)
            for _ in range(2):
                provider.prefetch("AtlasService", session_id="same-session")
            for _ in range(2):
                provider.queue_prefetch("AtlasService", session_id="same-session")
            self.assertEqual(len(provider._store.list_retrieval_audits()), 1)
            self.assertEqual(provider._store.list_pending_evaluations(), [])

    def test_queue_audit_persists_no_query_or_platform_identifiers_and_deduplicates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = self._home(tmp)
            provider = self._provider(home)
            sentinel = "RAW_QUERY_SENTINEL_934857 AtlasService local"

            provider.queue_prefetch(sentinel, session_id="RAW_SESSION_SENTINEL_123")
            provider.queue_prefetch(sentinel, session_id="RAW_SESSION_SENTINEL_123")

            audits = provider._store.list_retrieval_audits()
            self.assertEqual(len(audits), 1)
            self.assertNotIn("query", audits[0])
            self.assertNotIn("session", audits[0])
            database = provider._store.db_path.read_bytes()
            self.assertNotIn(b"RAW_QUERY_SENTINEL_934857", database)
            self.assertNotIn(b"RAW_SESSION_SENTINEL_123", database)
            self.assertNotIn(b"owner-1", database)

    def test_reconciliation_tracks_canonical_file_edits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = self._home(tmp)
            provider = self._provider(home)
            provider.queue_prefetch("AtlasService", session_id="session-1")
            self.assertIn("AtlasService runs locally", [row["content"] for row in provider._store.list_events()])

            (home / "memories" / "MEMORY.md").write_text("BeaconService runs locally\n", encoding="utf-8")
            provider.queue_prefetch("BeaconService", session_id="session-1")

            active = [row["content"] for row in provider._store.list_events()]
            self.assertIn("BeaconService runs locally", active)
            self.assertNotIn("AtlasService runs locally", active)

    def test_raw_turn_hooks_are_explicit_noops(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = self._home(tmp)
            provider = self._provider(home)
            sentinel = "RAW_TRANSCRIPT_SENTINEL_78123"
            provider.sync_turn(sentinel, sentinel, messages=[{"role": "user", "content": sentinel}])
            provider.on_turn_start(1, sentinel)
            provider.on_session_end([{"role": "user", "content": sentinel}])
            provider.on_pre_compress([{"role": "user", "content": sentinel}])
            provider.on_delegation(sentinel, sentinel)
            self.assertNotIn(sentinel.encode(), provider._store.db_path.read_bytes())

    def test_authorized_memory_write_mirror_uses_no_raw_provenance(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = self._home(tmp)
            provider = self._provider(home)
            metadata = {
                "session_id": "RAW_SESSION_ID",
                "platform": "discord",
                "tool_call_id": "RAW_TOOL_CALL_ID",
                "write_origin": "foreground",
            }
            provider.on_memory_write("add", "user", "User prefers long answers", metadata)
            provider.on_memory_write(
                "replace", "user", "User prefers concise answers", {**metadata, "old_text": "long answers"}
            )
            provider.on_memory_write("remove", "user", "", {**metadata, "old_text": "concise answers"})
            history = provider._store.list_events(active_only=False)
            self.assertEqual(len(history), 2)
            database = provider._store.db_path.read_bytes()
            self.assertNotIn(b"RAW_SESSION_ID", database)
            self.assertNotIn(b"RAW_TOOL_CALL_ID", database)

    def test_concurrent_provider_instances_preserve_all_shadow_audits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = self._home(tmp)
            providers = [self._provider(home) for _ in range(24)]
            with ThreadPoolExecutor(max_workers=12) as pool:
                list(pool.map(
                    lambda item: item[1].queue_prefetch(
                        f"AtlasService concurrent evaluation {item[0]}",
                        session_id=f"session-{item[0]}",
                    ),
                    enumerate(providers),
                ))
            store = providers[0]._store
            audits = store.list_retrieval_audits()
            self.assertEqual(len(audits), 24)
            self.assertEqual(sum(row["outcome"] == "error" for row in audits), 0)
            self.assertEqual(store.list_dropped_evaluations(), [])

    def test_permanent_database_lock_records_aggregate_drop_metric(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = self._home(tmp)
            provider = self._provider(home)
            lock = sqlite3.connect(provider._store.db_path)
            lock.execute("BEGIN EXCLUSIVE")
            try:
                provider.queue_prefetch("AtlasService", session_id="session-1")
            finally:
                lock.rollback()
                lock.close()
            self.assertEqual(provider._store.list_retrieval_audits(), [])
            self.assertEqual(len(provider._store.list_dropped_evaluations()), 1)

    def test_locked_database_retries_and_records_the_evaluation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = self._home(tmp)
            provider = self._provider(home)
            ready = threading.Event()

            def hold_lock() -> None:
                lock = sqlite3.connect(provider._store.db_path)
                lock.execute("BEGIN EXCLUSIVE")
                ready.set()
                time.sleep(0.2)
                lock.rollback()
                lock.close()

            thread = threading.Thread(target=hold_lock)
            thread.start()
            self.assertTrue(ready.wait(1.0))
            started = time.perf_counter()
            self.assertEqual(provider.prefetch("AtlasService", session_id="session-1"), "")
            self.assertLess(time.perf_counter() - started, 0.05)
            provider.queue_prefetch("AtlasService", session_id="session-1")
            thread.join(timeout=1.0)
            self.assertEqual(len(provider._store.list_retrieval_audits()), 1)
            self.assertEqual(provider._store.list_dropped_evaluations(), [])


if __name__ == "__main__":
    unittest.main()
