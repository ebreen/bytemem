# Security policy

## Supported version

ByteMem is an experimental shadow-memory provider. Security fixes are applied to the latest release line.

| Version | Supported |
|---|---|
| 0.2.x | Yes |
| Earlier snapshots | No |

## Reporting a vulnerability

Please use GitHub's **Report a vulnerability** flow under the repository's Security tab. That creates a private security advisory visible only to the reporter and maintainers.

Do not open a public issue for:

- secret persistence or scope-authorization bypasses;
- prompt/context injection paths;
- unsafe lifecycle, symlink, path-race, or recursive-deletion behavior;
- corruption that can produce a clean report;
- raw identifier or query persistence;
- unchecked or incomplete hard deletion;
- journal, manifest, key, database, WAL, or permission weaknesses.

A useful report includes the affected commit, platform and Python version, exact reproduction steps, expected behavior, observed behavior, and a minimal test case. Remove credentials and personal identifiers before submitting.

## Design commitments

The following properties are treated as security boundaries, not optional features:

- Hermes' `MEMORY.md` and `USER.md` remain canonical.
- `prefetch()` and `system_prompt_block()` return empty strings.
- ByteMem exposes no tools and has no active-recall mode.
- The runtime package performs no network or subprocess operations.
- Raw queries and raw platform/user/chat/session/tool identifiers are not persisted.
- Likely secrets are rejected before plaintext storage or deterministic hashing.
- Managed paths reject symlinks, special files, unsafe modes, and unexpected objects.
- Activation is last, deactivation is first, and both use provider compare-and-swap.
- Corrupt non-empty evidence cannot become a zero-error report.
- Purge and checked hard deletion are explicit operations.

A change that weakens one of these commitments needs a new threat review and release gate.

## Threat-model limits

ByteMem assumes an operator-controlled local account, a trustworthy Hermes installation, a trustworthy Python interpreter, and ordinary POSIX filesystem behavior.

It does not claim to protect data from:

- a hostile root user or kernel;
- a compromised Python runtime or Hermes process;
- hypervisor or storage-layer inspection;
- external backups, filesystem snapshots, exported databases, or SSD remapping history;
- an attacker who already controls the authorized Discord account and local user.

## Credential hygiene

Never include real credentials, private scope IDs, production config, databases, journals, keys, or trial evidence in issues, pull requests, fixtures, screenshots, or CI artifacts.
