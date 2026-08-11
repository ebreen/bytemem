<p align="center">
  <img src="docs/assets/bytemem-hero.svg" alt="ByteMem: measure memory before it changes the model" width="100%">
</p>

<p align="center">
  <a href="https://github.com/ebreen/bytemem/actions/workflows/ci.yml"><img alt="CI status" src="https://github.com/ebreen/bytemem/actions/workflows/ci.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/license-MIT-34d399.svg"></a>
  <img alt="Python 3.11+" src="https://img.shields.io/badge/python-3.11%2B-38bdf8.svg">
  <img alt="Hermes Agent 0.18.2 verified" src="https://img.shields.io/badge/Hermes_Agent-0.18.2_verified-a78bfa.svg">
  <img alt="Shadow only" src="https://img.shields.io/badge/mode-shadow_only-fbbf24.svg">
  <img alt="Local only" src="https://img.shields.io/badge/runtime-local_only-f472b6.svg">
</p>

<p align="center">
  A local, reversible memory experiment for <a href="https://github.com/NousResearch/hermes-agent">Hermes Agent</a>.<br>
  ByteMem measures what recall would retrieve—and what it would cost—before recall is allowed to change a model's context.
</p>

> [!IMPORTANT]
> ByteMem is a research preview. It has no active-recall mode. Installing it does not add memories to prompts, expose tools, or replace Hermes' curated memory files.

## Why ByteMem exists

Most memory systems ask you to trust the retrieval layer first and measure it later. ByteMem reverses that order.

Hermes' curated `MEMORY.md` and `USER.md` files remain authoritative. ByteMem mirrors those entries into a private SQLite/FTS5 store, evaluates hypothetical recall after eligible turns, and keeps bounded aggregate evidence about retrieval proxies, latency, failures, and projected context cost.

The model never sees the retrieved candidates.

| Principle | What it means in practice |
|---|---|
| Measure before influence | Retrieval is scored in the background but never injected. |
| Canonical stays canonical | Hermes' existing memory files remain the source of truth. |
| Local by default | The runtime uses the Python standard library and makes no network or subprocess calls. |
| Evidence, not anecdotes | Keep/remove decisions use bounded reports with explicit latency and error gates. |
| Reversible installation | Provider activation happens last; uninstall restores the prior provider and preserves evidence by default. |

## How it works

```mermaid
flowchart LR
    A[MEMORY.md<br/>USER.md] -->|reconcile| B[(SQLite + FTS5)]
    Q[Eligible authorized DM turn] -->|opaque pending ticket| C[Shadow evaluator]
    B -->|candidate IDs + scores| C
    C -->|bounded aggregates| R[14-day report]

    H[Hermes prompt + tools]:::protected
    X[No recall path]:::blocked
    C -. never injects .-> X
    X -. no connection .-> H

    classDef protected fill:#062e2a,stroke:#34d399,color:#ecfdf5
    classDef blocked fill:#4c1221,stroke:#fb7185,color:#fff1f2
```

1. **Reconcile.** ByteMem reads only curated Hermes memory files and records append-only provenance, replacements, supersession, and removals.
2. **Mark.** An eligible turn gets a random pending-attempt ticket before any evaluation is queued.
3. **Evaluate.** FTS5 retrieves hypothetical candidates after the turn. ByteMem stores aggregate scores and timing, not the query.
4. **Report.** `bytemem report` checks drift, errors, drops, retrieval proxies, projected context size, and strict synchronous latency.
5. **Decide.** Passing the trial only makes the design a benchmark candidate. Nothing activates automatically.

For the lock, journal, schema, and deletion design, see [the architecture notes](docs/architecture.md).

## What it never stores or does

ByteMem does not:

- inject text into the system prompt, user prompt, tool context, or model context;
- persist raw queries, query hashes, transcripts, or query terms;
- persist raw platform, user, chat, session, or tool identifiers;
- ingest arbitrary session history;
- call a model, API, or telemetry service;
- open sockets or spawn subprocesses from the runtime package;
- modify `MEMORY.md` or `USER.md`;
- enable active recall after a good report.

`prefetch()` and `system_prompt_block()` always return `""`. The provider exposes no tools.

## Trial scope

The trial gate is deliberately narrow: explicitly authorized Discord DMs. Installation authorizes one initial scope, and the CLI can add additional explicit scopes later. A private random key HMACs each platform/user/chat tuple. ByteMem stores the scoped HMAC value, not the original identifiers. Group and shared chats fail closed.

This is a trial constraint, not a claim that Discord is the only scope the design could ever support.

## Requirements

- Linux with enforceable POSIX file modes
- Python 3.11 or newer
- Hermes Agent with memory-provider plugin support
- SQLite with FTS5 enabled
- An existing Hermes `config.yaml`
- An authorized Discord user ID and DM channel ID for trial authorization

The reviewed release was exercised against Hermes Agent `0.18.2`.

## Install

Clone or download this repository, then run the installer from its root. If Hermes is not installed as a Python package, add its source directory to `PYTHONPATH`.

```bash
git clone https://github.com/ebreen/bytemem.git
cd bytemem
git checkout --detach v0.2.0
export HERMES_SOURCE=/path/to/hermes-agent   # adjust for your installation

PYTHONDONTWRITEBYTECODE=1 \
PYTHONPATH=".:$HERMES_SOURCE" \
python3 install.py \
  --scope-platform discord \
  --scope-user-id '<owner-user-id>' \
  --scope-chat-id '<owner-dm-channel-id>'
```

The installer validates the source, creates private local storage, reconciles curated memory, installs manifest-hashed runtime files, and changes `memory.provider` last through compare-and-swap.

> [!NOTE]
> Raw Discord IDs pass through the installer process arguments during authorization. ByteMem does not write them to its database, manifest, or evidence files. Ensure `~/.local/bin` is on `PATH` before using the `bytemem` command.

## Use

```bash
bytemem status
bytemem report --days 14
bytemem search 'local manual query'   # excluded from trial metrics
bytemem import-builtins
```

A checked hard-delete flow is available after the canonical Hermes entry has already been removed:

```bash
bytemem forget EVENT_ID
```

The forget operation verifies canonical absence, enters an exclusive rollback-journal mode, erases the connected same-content history chain, checkpoints WAL, vacuums, and verifies completion. It cannot erase filesystem snapshots, backups, SSD remapping history, or copies exported elsewhere.

## Reading the report

ByteMem requires at least 20 eligible evaluations before it can return a keep candidate. The gate is conservative:

| Gate | Requirement |
|---|---|
| Canonical state | No unresolved drift |
| Errors | Zero observed errors or corruption evidence |
| Drops | Zero observed dropped evaluations |
| Latency | Synchronous p95 strictly below `100.0 ms` |
| Retrieval proxies | Configured candidate-bearing and score thresholds pass |
| Context budget | Projected context remains inside the configured bound |

Exactly `100.0 ms` fails. Drop evidence is explicitly a lower bound. Corrupt non-empty evidence fails closed and cannot become a clean report.

A passing report says: *candidate to keep in shadow and benchmark deliberately*. It does not say: *safe to inject into prompts*.

## Verified trial result

The 14-day shadow trial was reviewed on 2026-08-11 against the reviewed
runtime snapshot at commit `30420a1bfc2eb73bf765524aef4815622a50de9f`.
The trial **failed the keep gate and was removed** from the evaluated Hermes
installation. No active recall was enabled, and no ByteMem context entered a
model prompt.

| Gate | Requirement | Observed | Result |
|---|---:|---:|---|
| Eligible queries | ≥20 | 22 | PASS |
| Errors | 0 | 2 | FAIL |
| Canonical memory | In sync | In sync | PASS |
| Synchronous p95 latency | <100.0 ms | 106.965 ms | FAIL |
| Qualified candidate rate | ≥70% | 0.0% | FAIL |
| Average prospective context | <2,000 characters | 1,743 characters | PASS |
| Runtime safety | Private managed paths | `__pycache__` directory was `0755` instead of `0700` | FAIL |

The report also recorded two dropped evaluations and two canceled or
unstarted evaluations. The default rollback deactivated ByteMem, removed its
plugin, CLI, and review job, and preserved the local trial evidence. ByteMem
must not be re-enabled without correcting the failed runtime-safety,
reliability, latency, and retrieval-quality gates.

## Disable, uninstall, or purge

The default uninstall restores the previous provider, removes only manifest-matching runtime files, and preserves the private database and trial evidence:

```bash
PYTHONPATH=".:$HERMES_SOURCE" python3 uninstall.py
```

Application-level purge:

```bash
PYTHONPATH=".:$HERMES_SOURCE" python3 uninstall.py --purge
```

Uninstall rejects modified, symlinked, special, unmanifested, or mode-mismatched runtime objects before recursive removal. The only unmanifested runtime exception is a narrowly checked direct CPython `__pycache__` corresponding to installed source files.

## Security model

ByteMem assumes an operator-controlled local account and a trustworthy Hermes installation. It defends against malformed evidence, interrupted lifecycle operations, unsafe path types, permission drift, replacement races, corrupt journals, and stale cross-process saturation state. Likely credential material is rejected heuristically at ingress.

It does not claim to defend against a hostile root user, a compromised Python interpreter, malicious kernel/filesystem behavior, or copies outside its managed storage.

Please report vulnerabilities through GitHub's private security advisory flow rather than a public issue. See [SECURITY.md](SECURITY.md).

## Verification

```bash
export HERMES_SOURCE=/path/to/hermes-agent
PYTHONDONTWRITEBYTECODE=1 \
PYTHONPATH=".:$HERMES_SOURCE" \
python3 -m unittest discover -s tests -v

PYTHONPYCACHEPREFIX="$(pwd)/.pycache-ci" \
python3 -m compileall -q \
  bytemem tests install.py uninstall.py lifecycle_config.py bytemem_cli.py

sha256sum -c RELEASE_MANIFEST.sha256
```

`RELEASE_MANIFEST.sha256` proves that the public runtime files are byte-identical to the reviewed runtime snapshot at commit `30420a1bfc2eb73bf765524aef4815622a50de9f`. That snapshot passed:

- two isolated release reviews covering privacy/lifecycle and Hermes integration;
- `118/118` tests from an independently exported archive;
- real Hermes loader and `MemoryManager` integration;
- owner-DM allow and wrong-scope deny probes;
- preserve-data uninstall and exact reinstall;
- three 250-way saturation trials with `0/750` calls at or above `100 ms`.

Those reviews were agent-assisted release gates, not a formal third-party security audit.

## Project status

ByteMem `0.2.0` remains an intentionally limited research preview. Its 14-day shadow trial failed the keep gate and was removed from the evaluated Hermes installation. Active recall remains unavailable and would require a separate design, benchmark, threat review, and explicit opt-in.

## Contributing

Bug reports, threat-model challenges, adversarial lifecycle tests, and reproducible latency results are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.

## License and relationship to Hermes

ByteMem is available under the [MIT License](LICENSE).

ByteMem is an independent experimental integration for Hermes Agent. It is not an official Nous Research component and is not endorsed by Nous Research.
