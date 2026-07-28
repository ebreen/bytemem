from __future__ import annotations

import tempfile
import time
import unittest
from pathlib import Path

from bytemem.retrieval import ByteMemRetriever
from bytemem.store import ByteMemStore


class ByteMemRetrievalTests(unittest.TestCase):
    def test_retrieve_ranks_relevant_active_events_and_respects_budget(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = ByteMemStore(Path(tmp) / "bytemem")
            store.initialize()
            relevant = store.add_event(
                "AtlasService uses the primary local data source and proxy mode is enabled",
                target="memory",
            )
            removed = store.add_event("Old AtlasService data source was legacy.example", target="memory")
            store.add_event("User prefers concise confirmed findings", target="user")
            store.remove_event(target="memory", old_text="legacy.example")
            retriever = ByteMemRetriever(store, max_results=8, max_chars=180)

            result = retriever.retrieve("What is the AtlasService data-source configuration?")

            self.assertTrue(result.candidates)
            self.assertEqual(result.candidates[0]["id"], relevant.event_id)
            self.assertNotIn(removed.event_id, [row["id"] for row in result.candidates])
            self.assertLessEqual(len(result.rendered), 180)
            self.assertIn(f"BM-{relevant.event_id}", result.rendered)
            self.assertNotIn("concise confirmed", result.rendered)

    def test_fts_operator_fuzz_and_oversized_unicode_are_bounded(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = ByteMemStore(Path(tmp) / "bytemem")
            store.initialize()
            store.add_event("AtlasService runs locally", target="memory")
            retriever = ByteMemRetriever(store)
            query = ('" OR NEAR(*) column:evil ( ) - + \x00 ' + "🧠AtlasService " * 10000)

            started = time.perf_counter()
            result = retriever.retrieve(query)
            elapsed = time.perf_counter() - started

            self.assertLessEqual(len(result.terms), 24)
            self.assertTrue(all(len(term) <= 128 for term in result.terms))
            self.assertLess(elapsed, 1.0)


if __name__ == "__main__":
    unittest.main()
