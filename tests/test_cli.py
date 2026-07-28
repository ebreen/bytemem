from __future__ import annotations

import fcntl
import json
import sqlite3
import stat
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from bytemem.canonical import reconcile_canonical
from bytemem.cli import forget_event, import_builtins, make_report
from bytemem.config import authorize_scope, load_config, save_config
from bytemem.store import ByteMemStore


class ByteMemCliTests(unittest.TestCase):
    def test_report_latency_gate_is_strictly_below_100ms(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / ".hermes"
            memories = home / "memories"
            memories.mkdir(parents=True)
            (memories / "MEMORY.md").write_text("Local fact\n", encoding="utf-8")
            (memories / "USER.md").write_text("Local preference\n", encoding="utf-8")
            root = home / "bytemem"
            save_config(root, {})
            store = ByteMemStore(root)
            store.initialize()
            reconcile_canonical(home, store)
            event_id = int(store.list_events(active_only=True)[0]["id"])
            for index in range(20):
                store.record_retrieval_audit(
                    candidates=[{"id": event_id, "score": 1.0}],
                    rendered_chars=100,
                    latency_ms=100.0 if index == 19 else 1.0,
                    outcome="hit",
                )
            report = make_report(store, hermes_home=home, days=14)
            self.assertEqual(report["retrievals"]["p95_latency_ms"], 100.0)
            self.assertFalse(report["decision"]["gates"]["p95_latency_under_100ms"])
            self.assertEqual(report["decision"]["recommendation"], "remove-or-rework")

    def test_canonical_file_symlink_fails_closed_without_removing_events(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / ".hermes"
            memories = home / "memories"
            memories.mkdir(parents=True)
            external = Path(tmp) / "external-memory.md"
            external.write_text("External content", encoding="utf-8")
            (memories / "MEMORY.md").symlink_to(external)
            (memories / "USER.md").write_text("", encoding="utf-8")
            store = ByteMemStore(home / "bytemem")
            store.initialize()
            event = store.add_event("Existing canonical fact", target="memory")

            with self.assertRaises(RuntimeError):
                reconcile_canonical(home, store)

            self.assertEqual([row["id"] for row in store.list_events()], [event.event_id])

    def test_import_reconciles_curated_files_and_is_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / ".hermes"
            memories = home / "memories"
            memories.mkdir(parents=True)
            (memories / "MEMORY.md").write_text(
                "AtlasService runs locally\n§\napi_key=" + "sk-" + "proj-" + "A" * 48 + "\n",
                encoding="utf-8",
            )
            (memories / "USER.md").write_text(
                "User prefers concise replies\n§\nUser values privacy\n",
                encoding="utf-8",
            )
            store = ByteMemStore(home / "bytemem")
            store.initialize()

            first = import_builtins(home, store)
            write_count = len(store.list_write_audits())
            second = import_builtins(home, store)

            self.assertEqual(first, {"added": 3, "removed": 0, "rejected-secret": 1})
            self.assertEqual(second, {"added": 0, "removed": 0, "rejected-secret": 1})
            self.assertEqual(len(store.list_write_audits()), write_count + 1)
            self.assertEqual(make_report(store, hermes_home=home)["writes"]["rejected_secrets"], 2)
            self.assertEqual(len(store.list_events()), 3)

    def test_config_is_private_scope_is_pseudonymous_and_active_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / ".hermes" / "bytemem"
            path = save_config(root, {"mode": "active"})
            digest = authorize_scope(root, "discord", "owner-1", "chat-1")

            config = load_config(root)
            self.assertEqual(config["mode"], "shadow")
            self.assertEqual(config["allowed_scopes"], [digest])
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE((root / "scope.key").stat().st_mode), 0o600)
            self.assertNotIn(b"owner-1", path.read_bytes())

    def test_report_is_aggregate_only_and_has_predeclared_decision_gates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / ".hermes"
            (home / "memories").mkdir(parents=True)
            (home / "memories" / "MEMORY.md").write_text("AtlasService runs locally\n", encoding="utf-8")
            (home / "memories" / "USER.md").write_text("User values privacy\n", encoding="utf-8")
            store = ByteMemStore(home / "bytemem")
            store.initialize()
            import_builtins(home, store)
            report = make_report(store, hermes_home=home, days=14)
            payload = json.dumps(report)

            self.assertTrue(report["canonical_drift"]["memory"]["in_sync"])
            self.assertEqual(report["shadow_invariant"]["injected_context_chars"], 0)
            self.assertEqual(report["decision"]["recommendation"], "insufficient-data")
            self.assertNotIn("AtlasService runs locally", payload)
            self.assertNotIn("review_samples", report)

            store.record_dropped_evaluation()
            report_with_drop = make_report(store, hermes_home=home, days=14)
            self.assertEqual(report_with_drop["retrievals"]["dropped_evaluations"], 1)
            self.assertTrue(report_with_drop["retrievals"]["drop_evidence_is_lower_bound"])
            self.assertEqual(report_with_drop["retrievals"]["errors"], 1)
            self.assertFalse(report_with_drop["decision"]["gates"]["zero_errors"])

    def test_malformed_drop_evidence_cannot_become_a_clean_keep_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / ".hermes"
            (home / "memories").mkdir(parents=True)
            (home / "memories" / "MEMORY.md").write_text("Reliable local fact\n", encoding="utf-8")
            (home / "memories" / "USER.md").write_text("", encoding="utf-8")
            store = ByteMemStore(home / "bytemem")
            store.initialize()
            import_builtins(home, store)
            event = store.list_events()[0]
            for _ in range(20):
                store.record_retrieval_audit(
                    candidates=[{**event, "score": 0.95}],
                    rendered_chars=100,
                    latency_ms=1.0,
                    outcome="hit",
                )
            store.drop_audit_path.write_bytes(b"null")
            store.drop_audit_path.chmod(0o600)

            report = make_report(store, hermes_home=home, days=14)
            self.assertGreaterEqual(report["retrievals"]["errors"], 1)
            self.assertFalse(report["decision"]["gates"]["zero_errors"])
            self.assertEqual(report["decision"]["recommendation"], "remove-or-rework")
            self.assertTrue(store.drop_audit_path.read_bytes().startswith(b"BYTDROP1"))

    def test_malformed_pending_evidence_cannot_become_a_clean_keep_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / ".hermes"
            (home / "memories").mkdir(parents=True)
            (home / "memories" / "MEMORY.md").write_text("Alpha memory\n", encoding="utf-8")
            (home / "memories" / "USER.md").write_text("", encoding="utf-8")
            root = home / "bytemem"
            save_config(root, {})
            store = ByteMemStore(root)
            store.initialize()
            event = store.add_event("Alpha memory", target="memory")
            candidate = {
                **next(row for row in store.list_events() if row["id"] == event.event_id),
                "score": 1.0,
            }
            for _index in range(20):
                store.record_retrieval_audit(
                    candidates=[candidate],
                    rendered_chars=8,
                    latency_ms=1.0,
                    outcome="hit",
                )
            store.attempt_audit_path.write_bytes(b"CORRUPT NONEMPTY ATTEMPT EVIDENCE\n")
            store.attempt_audit_path.chmod(0o600)
            report = make_report(store, hermes_home=home, days=14)
            self.assertGreater(report["retrievals"]["errors"], 0)
            self.assertFalse(report["decision"]["gates"]["zero_errors"])
            self.assertEqual(report["decision"]["recommendation"], "remove-or-rework")
            self.assertGreaterEqual(len(store.list_pending_evaluations()), 1)
            self.assertGreaterEqual(len(store.list_dropped_evaluations()), 1)

    def test_report_preserves_historical_candidate_aggregates_after_forget(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / ".hermes"
            (home / "memories").mkdir(parents=True)
            (home / "memories" / "MEMORY.md").write_text("", encoding="utf-8")
            (home / "memories" / "USER.md").write_text("", encoding="utf-8")
            store = ByteMemStore(home / "bytemem")
            store.initialize()
            import_builtins(home, store)
            low = store.add_event("Low scoring historical fact", target="memory")
            store.add_event("High scoring historical fact", target="memory")
            rows = store.list_events()
            candidates = [
                {**next(row for row in rows if row["id"] == low.event_id), "score": 0.2},
                {**next(row for row in rows if row["id"] != low.event_id), "score": 0.9},
            ]
            for _ in range(20):
                store.record_retrieval_audit(
                    candidates=candidates,
                    rendered_chars=100,
                    latency_ms=1.0,
                    outcome="hit",
                )
            self.assertTrue(store.hard_delete_checked(
                low.event_id,
                canonical_entries={"memory": set(), "user": set()},
            ))
            import_builtins(home, store)
            report = make_report(store, hermes_home=home, days=14)
            self.assertEqual(report["retrievals"]["average_candidates"], 2.0)
            self.assertEqual(report["retrievals"]["qualified_candidate_rate"], 0.5)
            self.assertEqual(report["decision"]["recommendation"], "remove-or-rework")

    def test_report_sums_rejected_secret_counts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / ".hermes"
            (home / "memories").mkdir(parents=True)
            (home / "memories" / "MEMORY.md").write_text("", encoding="utf-8")
            (home / "memories" / "USER.md").write_text("", encoding="utf-8")
            store = ByteMemStore(home / "bytemem")
            store.initialize()
            store.reconcile(
                target="memory",
                entries=("password: one-long-secret-value", "token=two-long-secret-values", "api_key=three-long-secret-values"),
                fingerprint="secret-batch",
            )
            store.reconcile(target="user", entries=(), fingerprint="empty-user")
            report = make_report(store, hermes_home=home, days=14)
            self.assertEqual(report["writes"]["rejected_secrets"], 3)

    def test_short_report_does_not_destroy_longer_window_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / ".hermes"
            (home / "memories").mkdir(parents=True)
            (home / "memories" / "MEMORY.md").write_text("", encoding="utf-8")
            (home / "memories" / "USER.md").write_text("", encoding="utf-8")
            store = ByteMemStore(home / "bytemem")
            store.initialize()
            import_builtins(home, store)
            store.record_retrieval_audit(
                candidates=[], rendered_chars=0, latency_ms=1.0, outcome="miss"
            )
            with sqlite3.connect(store.db_path) as conn:
                conn.execute(
                    "UPDATE retrieval_audit SET created_at=?",
                    (time.time() - 3 * 86400,),
                )
            self.assertEqual(make_report(store, hermes_home=home, days=1)["retrievals"]["queries"], 0)
            self.assertEqual(make_report(store, hermes_home=home, days=14)["retrievals"]["queries"], 1)

    def test_parser_only_splits_standalone_hermes_delimiter(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / ".hermes"
            memories = home / "memories"
            memories.mkdir(parents=True)
            (memories / "MEMORY.md").write_bytes(
                b"Literal section sign: \xc2\xa7 stays inside\r\n\xc2\xa7\r\nSecond entry\r\n"
            )
            (memories / "USER.md").write_text("", encoding="utf-8")
            store = ByteMemStore(home / "bytemem")
            store.initialize()
            result = import_builtins(home, store)
            self.assertEqual(result["added"], 2)
            self.assertEqual(len(store.list_events()), 2)

    def test_forget_refuses_when_connected_replacement_is_still_canonical(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / ".hermes"
            memories = home / "memories"
            memories.mkdir(parents=True)
            memory_file = memories / "MEMORY.md"
            memory_file.write_text("Corrected fact\n", encoding="utf-8")
            (memories / "USER.md").write_text("", encoding="utf-8")
            store = ByteMemStore(home / "bytemem")
            store.initialize()
            original = store.add_event("Original fact", target="memory")
            store.replace_event("Corrected fact", target="memory", old_text="Original fact")
            with self.assertRaisesRegex(RuntimeError, "connected entry remains"):
                forget_event(home, store, int(original.event_id))
            memory_file.write_text("", encoding="utf-8")
            self.assertTrue(forget_event(home, store, int(original.event_id)))
            self.assertEqual(store.list_events(active_only=False), [])

    def test_forget_cannot_delete_a_canonical_replacement_added_mid_operation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / ".hermes"
            memories = home / "memories"
            memories.mkdir(parents=True)
            memory_path = memories / "MEMORY.md"
            memory_path.write_text("", encoding="utf-8")
            (memories / "USER.md").write_text("", encoding="utf-8")
            store = ByteMemStore(home / "bytemem")
            store.initialize()
            old_id = store.add_event("Original fact", target="memory").event_id
            self.assertIsNotNone(old_id)
            replacement_done = threading.Event()
            replacement_result: list[str] = []

            def writer() -> None:
                lock_path = memory_path.with_suffix(memory_path.suffix + ".lock")
                with lock_path.open("a+", encoding="utf-8") as handle:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
                    try:
                        memory_path.write_text("Corrected fact\n", encoding="utf-8")
                        result = store.replace_event(
                            "Corrected fact", target="memory", old_text="Original fact"
                        )
                        replacement_result.append(result.status)
                    finally:
                        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
                replacement_done.set()

            original_delete = store._hard_delete_once
            writer_thread: list[threading.Thread] = []

            def interleaved_delete(event_id: int) -> bool:
                thread = threading.Thread(target=writer)
                writer_thread.append(thread)
                thread.start()
                replacement_done.wait(0.2)
                return original_delete(event_id)

            with patch.object(store, "_hard_delete_once", side_effect=interleaved_delete):
                self.assertTrue(forget_event(home, store, int(old_id)))
            writer_thread[0].join(timeout=2)
            self.assertFalse(writer_thread[0].is_alive())
            reconcile_canonical(home, store)
            self.assertEqual([row["content"] for row in store.list_events()], ["Corrected fact"])
            self.assertEqual(replacement_result, ["not-found"])

    def test_forget_refuses_canonical_entry_then_erases_after_builtin_removal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / ".hermes"
            memories = home / "memories"
            memories.mkdir(parents=True)
            memory_file = memories / "MEMORY.md"
            memory_file.write_text("Temporary canonical fact\n", encoding="utf-8")
            (memories / "USER.md").write_text("", encoding="utf-8")
            store = ByteMemStore(home / "bytemem")
            store.initialize()
            import_builtins(home, store)
            event_id = store.list_events()[0]["id"]

            with self.assertRaises(RuntimeError):
                forget_event(home, store, event_id)

            memory_file.write_text("", encoding="utf-8")
            import_builtins(home, store)
            memory_file.write_text("Temporary canonical fact\n", encoding="utf-8")
            import_builtins(home, store)
            latest_event_id = store.list_events()[0]["id"]
            self.assertNotEqual(event_id, latest_event_id)
            memory_file.write_text("", encoding="utf-8")
            import_builtins(home, store)
            self.assertTrue(forget_event(home, store, latest_event_id))
            self.assertEqual(store.list_events(active_only=False), [])
            self.assertNotIn("memory", [row["target"] for row in store.canonical_status()])


if __name__ == "__main__":
    unittest.main()
