# ByteMem Shadow Trial Implementation Plan

> **Status:** security-revised shadow-only trial. Built-in Hermes memory remains canonical.

## Goal

Build a reversible, local-only Hermes memory provider that mirrors and reconciles only curated `MEMORY.md`/`USER.md` entries, evaluates bounded query-driven recall after turns, and gathers aggregate evidence without ever changing model context.

## Architecture and invariants

- ByteMem is a user-installed `MemoryProvider` backed by profile-scoped SQLite/FTS5 under `$HERMES_HOME/bytemem/`.
- This trial build has **no active mode**. `system_prompt_block()` and `prefetch()` always return `""`; there are no tools.
- `sync_turn`, transcript-bearing hooks, compression, delegation, and session-end hooks are explicit no-ops.
- Shadow evaluation runs only through `queue_prefetch()`, after the turn path, and is restricted to an installation-keyed allowlist of an exact Discord DM platform/user/chat scope. Shared/group chats fail closed.
- Raw queries, normalized terms, deterministic query hashes, raw session/platform/chat/user/tool identifiers, and transcripts are never persisted.
- In-memory, installation-random-keyed HMACs provide bounded per-process deduplication.
- Built-in files are authoritative. Background reconciliation secret-filters entries before deriving a safe accepted-content fingerprint, catching foreground writes, staged approvals, background review, reset, and manual edits without persisting whole-file digests.
- Provider/runtime modules use the Python standard library only and perform no network/process execution.

## Task 1 — Secure event store

**Files:** `bytemem/store.py`, `tests/test_store.py`

- Validate that managed roots/files are not symlinks and are regular files/directories.
- Harden root to `0700`; DB, WAL, SHM, configuration, keys, manifests, locks, and transaction journals to `0600`.
- Use schema-versioned events, FTS, aggregate write audits, aggregate retrieval audits, normalized candidate relations, and secret-filtered canonical fingerprints.
- Add atomically with partial unique constraints; replace via explicit supersession; soft-remove from active recall.
- Reject likely secrets before hashing or persistence across add, replacement content, and transient `old_text`.
- Use short SQLite lock timeouts, bounded retries, atomic transactions, WAL, foreign keys, and `secure_delete`.
- Hard deletion enters exclusive rollback-journal mode before mutation, erases all same-content historical copies and connected supersession rows, invalidates the target fingerprint, vacuums, restores WAL, and verifies checkpoint completion. Active readers cause a pre-mutation failure.
- Document limitation: filesystem snapshots, external backups, SSD remapping, and already-exported copies cannot be retroactively erased.
- Bound retrieval/write evidence by configured age/count on write; use a stricter `min(audit_max_rows, 100)` cap for synchronous pending/drop evidence, count and skip new attempts once pending is full rather than rewriting/evicting the pending set, coalesce concurrent in-process drops into one durable fixed-ring update, and label retained drop counts as lower bounds. Sync first pending publication, publish an exact-`0600` durable full-capacity marker, singleflight its first descriptor validation, and elect one guarded latch publisher so fresh-process simultaneous overflow callers avoid the attempt lock. Cache only after successful publication, but check non-secret marker identity metadata on every call so cross-process resolution below cap invalidates stale count/cache state. Refresh after retention expiry, and turn malformed or unsafe-mode pending/marker/legacy-drop evidence into conservative durable pending/drop error evidence rather than a clean state.
- Rebuild deficient legacy candidate/write-audit tables with exact cascading foreign keys inside the schema transaction; copy only valid rows, verify the FK shape/check, and stamp the new version last.

## Task 2 — Bounded retrieval and private shadow metrics

**Files:** `bytemem/retrieval.py`, `tests/test_retrieval.py`

- Bound raw transient query processing to 8,192 characters, 24 tokens, and 128 characters per token.
- Construct FTS syntax only from quoted tokenizer output; never accept query operators verbatim.
- Search active events and rank deterministically by overlap, importance, confidence, recency, updated time, and event ID.
- Enforce result and prospective-context character limits.
- Persist only timestamp, candidate count, prospective character count, latency, outcome, candidate event IDs, and scores. A fixed-size binary timestamp ring records DB/attempt drops without query data or unbounded synchronous rewrites.
- Keep manual CLI searches outside trial metrics.
- Fuzz FTS operators, NULs, Unicode, and oversized inputs.

## Task 3 — Hermes provider and canonical reconciliation

**Files:** `bytemem/__init__.py`, `bytemem/canonical.py`, `bytemem/plugin.yaml`, `tests/test_provider.py`, `tests/test_loader_safety.py`

- Implement `register(ctx)`, configuration schema/save, session switching, and all relevant no-op hooks.
- Resolve storage from `hermes_home`; never hard-code the profile.
- Restrict writes/evaluation using an installation-keyed HMAC of the explicit Discord DM platform/user/chat owner scope; reject shared chats, unknown users/chats, cron, flush, and non-primary contexts.
- Mirror built-in add/replace/remove operations with an allowlisted `source_kind` only; discard raw metadata.
- Parse the exact Hermes `"\n§\n"` delimiter and reconcile canonical files before each queued evaluation so direct file writers cannot cause lasting drift.
- Serialize cross-instance evaluation with a profile lock, retry bounded SQLite contention, and make any final dropped metric visible to reports.
- Keep synchronous prefetch empty and bounded: durably publish a short-write-safe random attempt marker, wait at most 2 ms for its lock, publish an exact-`0600` durable marker when pending is full, singleflight fresh-process descriptor validation, coalesce the first concurrent drops for 1 ms, elect one guarded durable-latch publisher while followers avoid the attempt lock, and cache only after publication while marker-identity checks invalidate stale cross-process state; catch queued failures without logging query/exception content.
- Test actual Hermes loader behavior with network/process APIs blocked.

## Task 4 — Aggregate reporting and transactional lifecycle

**Files:** `bytemem/cli.py`, `bytemem_cli.py`, `install.py`, `uninstall.py`, `tests/test_cli.py`, `tests/test_install.py`

- CLI: `init`, `status`, `search`, `report`, `import-builtins`, `authorize-scope`, and `forget`. There is no mode command.
- Default reports are aggregate-only: drift, counts, hit rate, score quality proxy, prospective bytes, latency, errors, and decision gates. They do not include query/content samples.
- Installer validates source ownership/writability, stages an immutable private package copy, installs a hashed regular-file CLI wrapper, seeds/reconciles curated memory, records a private manifest, and changes `memory.provider` last.
- Installation requires an existing regular Hermes config and an explicit owner scope; missing-config activation fails before staging so exact absence is preserved.
- Pre-commit failures roll back code/config/data exactly. A strictly `0600` install journal either rolls back an abrupt pre-commit exit or finalizes an abrupt post-commit cleanup only after verifying required database/config/key/manifest artifacts, SQLite v3 integrity, scope consistency, non-secret scope-key inode/time metadata, exact plugin/CLI hashes, safe path types/modes, and provider state.
- Provider CAS uses a separate minimal private recovery journal. Replacement and exchanged-old full-config temporary inodes stay `0600` even when the live config mode is more permissive; abrupt exits and synchronous pre/post-exchange exceptions restore exact bytes and mode while rollback remains possible, and recovery state is never unconditionally discarded on failure.
- Manifest records previous provider, config mode, managed file hashes, and scheduled review job ID; Hermes config contents and deterministic config hashes are not copied into ByteMem storage.
- Uninstall uses compare-and-swap semantics: restore the previous provider only when the current provider is still `bytemem`; preserve unrelated config edits; consume its manifest with the same bounded `O_NOFOLLOW`, exact-`0600`, inode-revalidated reader; revalidate runtime both before deactivation and immediately before recursive deletion; and reject unmanifested directories/files while allowing only exact-mode, manifest-matching code, a narrowly bounded direct current-interpreter bytecode cache, and the exact CLI.
- `--purge` validates the exact non-symlink profile data root. Default uninstall preserves trial data.

## Task 5 — Deployment and evidence review

1. Run unit, syntax, whitespace, loader-isolation, contention, permission, install/uninstall, and real-Hermes sandbox checks.
2. Obtain an independent implementation/security review and resolve all release-blocking findings.
3. Install to the active profile with explicit owner scope, without restarting/killing the gateway from inside itself.
4. Verify config modes, provider discovery/initialization, canonical drift, data permissions, aggregate reports, and exact rollback.
5. Schedule a one-shot review after 14 days and record its job ID in the private install manifest.

### Predeclared keep/remove gates

The review is decision-ready only after at least 20 eligible queued evaluations. A keep candidate requires all of:

- zero injected ByteMem context and no active path;
- zero recorded evaluation errors;
- canonical memory in sync;
- p95 evaluation under 100 ms;
- at least 70% of returned candidates scoring at least 0.65;
- average prospective context under 2,000 characters.

Passing does **not** enable injection. It only justifies a separate deliberate benchmark and design review. Any privacy failure, scope leak, unexplained drift, or failed rollback is an immediate remove decision.
