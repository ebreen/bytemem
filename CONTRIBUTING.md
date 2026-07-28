# Contributing

ByteMem is small on purpose. Its safety comes from keeping the trust boundary narrow and testing the awkward failure paths, not from adding features quickly.

## Good contributions

The most useful contributions are:

- reproducible privacy or lifecycle bugs;
- adversarial tests for symlinks, replacement races, permissions, interrupted writes, malformed evidence, and cross-process state;
- SQLite migration and deletion tests;
- latency reproductions under realistic concurrency;
- clearer reports and operator documentation;
- compatibility fixes for released Hermes Agent versions.

Active recall, transcript ingestion, remote storage, telemetry, and network-backed features are outside the current release model. Discuss those in an issue before writing code.

## Development setup

ByteMem uses the Python standard library at runtime. Tests need a Hermes Agent installation on `PYTHONPATH`.

```bash
git clone <your-fork-url>
cd bytemem

export HERMES_SOURCE=/path/to/hermes-agent
PYTHONDONTWRITEBYTECODE=1 \
PYTHONPATH=".:$HERMES_SOURCE" \
python3 -m unittest discover -s tests -v
```

Compile the complete Python surface:

```bash
PYTHONPYCACHEPREFIX="$(pwd)/.pycache-ci" \
python3 -m compileall -q \
  bytemem tests install.py uninstall.py lifecycle_config.py bytemem_cli.py
```

## Change process

1. Start with a failing regression test.
2. Make the smallest change that fixes the root cause.
3. Run the focused test, then the complete suite.
4. Run `git diff --check` and compile all Python files.
5. Check that no secret, raw identifier, private path, database, journal, or generated cache was added.
6. Update architecture or operator docs when behavior changes.

Keep runtime dependencies at zero unless there is a compelling, reviewed reason to change that constraint.

## Pull requests

A pull request should explain:

- the failure or limitation;
- the security/privacy boundary it touches;
- how the regression test fails before the fix;
- complete test output after the fix;
- rollback or compatibility implications.

Do not describe a local test run as a security audit. Do not call a latency result representative unless the workload, concurrency, host, and sample count are included.

## Style

- Use `pathlib.Path` for filesystem work where descriptor-relative operations are not required.
- Fail closed on malformed, unknown, unsafe, or replaced state.
- Keep private files at `0600` and managed directories at `0700` on POSIX.
- Avoid logging paths or values that may contain credentials or raw scope identity.
- Preserve the invariant that provider hooks return no model context.
- Prefer explicit bounds for reads, rows, timestamps, retries, locks, and evidence.

## Responsible disclosure

Security reports belong in a private GitHub security advisory. See [SECURITY.md](SECURITY.md).
