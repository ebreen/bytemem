from __future__ import annotations

import re
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from .store import ByteMemStore

_STOPWORDS = frozenset({
    "a", "about", "an", "and", "are", "as", "at", "be", "by", "can", "did",
    "do", "does", "for", "from", "had", "has", "have", "how", "i", "if", "in",
    "is", "it", "its", "me", "my", "of", "on", "or", "our", "please", "that",
    "the", "their", "this", "to", "was", "we", "were", "what", "when", "where",
    "which", "who", "why", "with", "would", "you", "your",
})
_TOKEN_RE = re.compile(r"[^\W_]+", re.UNICODE)


@dataclass(frozen=True)
class RetrievalResult:
    terms: tuple[str, ...]
    candidates: list[dict[str, Any]]
    rendered: str


class ByteMemRetriever:
    """Bounded local retrieval over active ByteMem events."""

    def __init__(self, store: ByteMemStore, *, max_results: int = 8, max_chars: int = 6000) -> None:
        self.store = store
        self.max_results = max(1, min(20, int(max_results)))
        self.max_chars = max(128, min(12000, int(max_chars)))

    def retrieve(self, query: str) -> RetrievalResult:
        terms = self.query_terms(query)
        if not terms:
            return RetrievalResult(terms, [], "")
        match_query = " OR ".join(f'"{term}"' for term in terms)
        raw = self.store.search_candidates(match_query, limit=min(60, self.max_results * 5))
        query_tokens = set(terms)
        now = time.time()
        for candidate in raw:
            content_tokens = set(self.query_terms(str(candidate.get("content", "")), drop_stopwords=False))
            overlap = len(query_tokens & content_tokens) / max(1, len(query_tokens))
            age_days = max(0.0, now - float(candidate.get("updated_at") or now)) / 86400.0
            recency = 1.0 / (1.0 + age_days / 365.0)
            importance = max(0.0, min(1.0, float(candidate.get("importance", 0.8))))
            confidence = max(0.0, min(1.0, float(candidate.get("confidence", 1.0))))
            candidate["score"] = round(
                (0.72 * overlap + 0.18 * importance + 0.10 * recency) * confidence,
                6,
            )
        raw.sort(key=lambda row: (row["score"], row["updated_at"], row["id"]), reverse=True)
        selected = raw[: self.max_results]
        rendered, included_ids = self._render(selected)
        included = [row for row in selected if int(row["id"]) in included_ids]
        return RetrievalResult(terms, included, rendered)

    @classmethod
    def query_terms(cls, query: str, *, drop_stopwords: bool = True) -> tuple[str, ...]:
        # Bound CPU/memory and ensure FTS operators are never accepted verbatim.
        text = str(query or "")[:8192].casefold()
        seen: set[str] = set()
        terms: list[str] = []
        for match in _TOKEN_RE.finditer(text):
            token = match.group(0)[:128]
            if len(token) < 2 or (drop_stopwords and token in _STOPWORDS):
                continue
            if token not in seen:
                seen.add(token)
                terms.append(token)
            if len(terms) >= 24:
                break
        return tuple(terms)

    def _render(self, candidates: list[dict[str, Any]]) -> tuple[str, set[int]]:
        if not candidates:
            return "", set()
        header = "## ByteMem — prospective curated recall\n"
        lines: list[str] = []
        used = len(header)
        included: set[int] = set()
        for row in candidates:
            date = datetime.fromtimestamp(float(row["updated_at"]), tz=timezone.utc).date().isoformat()
            line = (
                f"- [BM-{row['id']} | {row['target']} | {date} | score={row['score']:.3f}] "
                f"{row['content']}\n"
            )
            if used + len(line) > self.max_chars:
                continue
            lines.append(line)
            included.add(int(row["id"]))
            used += len(line)
        return ((header + "".join(lines)).rstrip(), included) if lines else ("", set())
