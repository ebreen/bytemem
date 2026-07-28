# ByteMem architecture

ByteMem is a shadow evaluator, not an active retrieval layer. Its architecture is built around one invariant:

> Candidate recall may be measured, but no candidate may enter model context.

## Boundaries

```mermaid
flowchart TB
    subgraph Hermes[Hermes Agent]
        M[Memory manager]
        C1[MEMORY.md]
        C2[USER.md]
        P[Prompt builder]
    end

    subgraph ByteMem[ByteMem local trust boundary]
        R[Canonical reconciler]
        S[(SQLite / WAL / FTS5)]
        A[DM authorization]
        T[Pending ticket journal]
        E[Shadow evaluator]
        G[Aggregate report]
    end

    C1 --> R
    C2 --> R
    R --> S
    A --> T
    T --> E
    S --> E
    E --> G
    M -->|prefetch returns empty| A
    ByteMem -. no output path .-> P
```

The runtime package does not import networking or process-execution modules. Evaluation runs against local SQLite state after an opaque pending ticket has been durably published.

## Canonical reconciliation

Hermes' curated files remain authoritative. ByteMem parses only `MEMORY.md` and `USER.md`, under the same lock domain used by Hermes' memory manager.

Each accepted item becomes an append-only event. Changes create replacement and supersession edges instead of mutating old provenance in place. Removal marks the current event as absent while retaining the connected history needed for checked hard deletion.

Canonical content is screened for likely secrets before plaintext persistence or deterministic hashing. Startup maintenance physically removes prohibited legacy secret rows and unsafe legacy reconciliation fingerprints before the provider becomes available.

## Shadow turn lifecycle

An eligible turn follows this sequence:

```mermaid
sequenceDiagram
    participant H as Hermes
    participant B as ByteMem provider
    participant J as Pending journal
    participant D as SQLite/FTS5

    H->>B: prefetch(query, owner DM scope)
    B->>B: HMAC scope authorization
    B->>J: durably append random ticket
    B-->>H: ""
    H->>B: queue evaluation after turn
    B->>D: reconcile canonical files
    B->>D: retrieve hypothetical candidates
    B->>D: append aggregate audit
    B->>J: resolve ticket
    Note over H,B: no candidate text returns to Hermes
```

The journal exists to make attempted work observable. If evaluation cannot be queued, completes with an error, is cancelled, or loses a persistence race, the report retains conservative error/drop evidence rather than quietly treating the attempt as clean.

## Bounded contention

Synchronous prefetch has a strict latency role. It writes at most a random ticket and timestamp, then returns an empty string.

- Pending/drop evidence is capped at `min(audit_max_rows, 100)`.
- Attempt-lock acquisition is bounded.
- A durable `evaluation-attempts.full` marker lets saturated callers skip before entering the attempt lock.
- One in-process leader probes uncached marker metadata while followers converge.
- Marker identity and disappearance invalidate stale process-local state after cross-process resolution.
- Drop evidence is coalesced and explicitly reported as a lower bound.

Unsafe or malformed marker/journal evidence is corruption evidence. Permission hardening cannot normalize it into a clean state.

## Storage

ByteMem uses SQLite in WAL mode with FTS5. The schema tracks:

- append-only canonical events and provenance;
- content rows and FTS candidates;
- supersession/removal edges;
- bounded retrieval aggregates;
- write/reconciliation audits;
- schema and maintenance metadata.

Schema upgrades inspect actual indexes and foreign keys. Version 3 is stamped only after the required uniqueness and exact `ON DELETE CASCADE` relationships are verified inside the migration transaction.

## Scope privacy

The trial accepts one Discord DM tuple during installation. A random private installation key HMACs the platform, user, and chat identity. Only the HMAC result is stored. The key itself is a private `0600` file.

The key is not hashed into the manifest. Replacement detection uses non-secret filesystem identity metadata, avoiding a stable key-derived digest.

Raw queries, query hashes, query terms, platform IDs, user IDs, chat IDs, session IDs, and tool IDs are excluded from persisted trial evidence.

## Lifecycle transactions

Installation is activation-last:

1. validate source and destination ancestors;
2. construct storage, import state, config, and key under a private staging root;
3. install manifest-hashed plugin and CLI files;
4. atomically exchange staged data into place;
5. validate complete committed state;
6. compare-and-swap `memory.provider` to `bytemem`.

Recovery journals contain minimal state and never duplicate the full Hermes config. Any temporary inode containing complete config bytes is `0600` for its whole lifetime.

Uninstall is deactivation-first and fail-closed. It restores the prior provider only if the current provider is still ByteMem, clears scheduled-job state before final runtime validation, and recursively removes code only after exact manifest, object-type, mode, hash, directory, and cache checks pass.

The default uninstall keeps the database. `--purge` is explicit.

## Checked hard deletion

`bytemem forget EVENT_ID` is available only after the corresponding canonical Hermes entry is absent. It:

1. enters an exclusive process/file lock domain;
2. rechecks the canonical snapshot;
3. records a rollback journal;
4. removes every connected same-content history row;
5. invalidates relevant canonical reconciliation state;
6. checkpoints WAL and vacuums;
7. verifies physical database cleanup before leaving rollback mode.

The command cannot promise deletion from external backups, filesystem snapshots, SSD remapping history, or exported copies.

## Release gate

A report cannot recommend keeping the trial unless all configured evidence thresholds pass. The synchronous latency criterion is strict: p95 must be below `100.0 ms`; equality fails.

A pass authorizes only more shadow evaluation or a separate benchmark. ByteMem contains no transition to active recall.
