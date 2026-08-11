# Changelog

All notable changes to ByteMem are documented here.

The project follows semantic versioning while it remains a research preview.

## [Unreleased]

### Trial outcome

- Completed the 14-day shadow review against the reviewed `0.2.0` runtime
  snapshot.
- Failed the keep gate: 2 errors, 2 dropped evaluations, p95 latency of
  `106.965 ms` against a strict `<100.0 ms` limit, and a `0.0%` qualified
  candidate rate.
- Failed runtime safety because the generated `__pycache__` directory was
  `0755` instead of the required `0700`.
- Confirmed canonical memory stayed in sync, prospective context averaged
  `1,743` characters, and no ByteMem context was injected.
- Removed the evaluated installation with the default rollback, preserving
  the local trial evidence. Active recall remains unavailable.

## [0.2.0] - 2026-07-28

### Added

- Local SQLite/WAL/FTS5 shadow retrieval over curated Hermes memory.
- Owner-authorized Discord DM scope using installation-keyed HMAC.
- Bounded retrieval, reconciliation, write, pending, drop, and latency evidence.
- Conservative 14-day report with a strict synchronous p95 gate.
- Canonical-aware checked hard deletion with connected-history removal.
- Transactional install, recovery, provider compare-and-swap, uninstall, and purge.
- Exact runtime manifests and narrowly validated CPython cache handling.
- Cross-process saturation marker and stale-cache invalidation.

### Security and privacy

- Recall candidates never enter model context.
- Raw queries, transcripts, and raw platform/user/chat/session/tool identifiers are excluded from persisted evidence.
- Likely secrets are rejected before plaintext storage or deterministic hashing.
- Managed paths enforce private POSIX modes and reject symlinks, special objects, and unexpected namespaces.
- Malformed non-empty attempt/drop/capacity evidence becomes conservative error evidence.
- Complete-config lifecycle temporaries remain private for their full lifetime.

### Verification

The reviewed runtime snapshot passed `118/118` archive tests, isolated privacy/lifecycle and Hermes integration reviews, preserve-data rollback/reinstall, and three 250-way saturation probes with no calls at or above `100 ms`.

## [0.1.0] - 2026-07-27

Initial design and implementation snapshot. Superseded by 0.2.0 after release-gate hardening.
