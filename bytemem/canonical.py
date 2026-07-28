from __future__ import annotations

import fcntl
import os
import stat
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from .store import ByteMemStore

_FILES = (("MEMORY.md", "memory"), ("USER.md", "user"))


def parse_entries(text: str) -> list[str]:
    # Match Hermes memory_tool.py exactly: text mode normalizes newlines, then
    # only a standalone section-sign line separates entries.
    normalized = str(text or "").replace("\r\n", "\n").replace("\r", "\n")
    return [entry.strip() for entry in normalized.split("\n§\n") if entry.strip()]


def _read_regular_or_missing(path: Path) -> bytes:
    if path.is_symlink():
        raise RuntimeError(f"Hermes canonical memory must not be a symlink: {path}")
    if not path.exists():
        return b""
    if not path.is_file():
        raise RuntimeError(f"Hermes canonical memory must be a regular file: {path}")
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise RuntimeError(f"unable to safely open Hermes canonical memory: {path}") from exc
    try:
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode):
            raise RuntimeError(f"Hermes canonical memory must be a regular file: {path}")
        chunks: list[bytes] = []
        while True:
            chunk = os.read(fd, 64 * 1024)
            if not chunk:
                break
            chunks.append(chunk)
        current = path.stat(follow_symlinks=False)
        if current.st_dev != opened.st_dev or current.st_ino != opened.st_ino:
            raise RuntimeError(f"Hermes canonical memory changed during snapshot: {path}")
        return b"".join(chunks)
    finally:
        os.close(fd)


def _read_canonical_unlocked(hermes_home: str | Path) -> dict[str, dict[str, Any]]:
    home = Path(hermes_home).expanduser()
    result: dict[str, dict[str, Any]] = {}
    for filename, target in _FILES:
        path = home / "memories" / filename
        raw = _read_regular_or_missing(path)
        text = raw.decode("utf-8", errors="replace")
        result[target] = {
            "entries": parse_entries(text),
            "fingerprint": "store-derived-after-secret-filter",
            "path": str(path),
        }
    return result


@contextmanager
def canonical_snapshot(hermes_home: str | Path):
    home = Path(hermes_home).expanduser()
    for ancestor in (*reversed(home.parents), home):
        if ancestor == ancestor.parent:
            continue
        if ancestor.is_symlink() or (ancestor.exists() and not ancestor.is_dir()):
            raise RuntimeError(f"Hermes home path must contain only regular directories: {ancestor}")
    memories = home / "memories"
    if memories.is_symlink() or (memories.exists() and not memories.is_dir()):
        raise RuntimeError("Hermes memories path must be a regular directory")
    memories.mkdir(parents=True, exist_ok=True)
    descriptors: list[int] = []
    try:
        for filename, _target in _FILES:
            memory_path = memories / filename
            lock_path = memory_path.with_suffix(memory_path.suffix + ".lock")
            if lock_path.is_symlink() or (lock_path.exists() and not lock_path.is_file()):
                raise RuntimeError(f"Hermes memory lock must be a regular file: {lock_path}")
            flags = os.O_RDWR | os.O_CREAT
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            fd = os.open(lock_path, flags, 0o600)
            os.fchmod(fd, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX)
            descriptors.append(fd)
        yield _read_canonical_unlocked(home)
    finally:
        for fd in reversed(descriptors):
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)


def read_canonical(hermes_home: str | Path) -> dict[str, dict[str, Any]]:
    with canonical_snapshot(hermes_home) as canonical:
        return canonical


def reconcile_canonical(hermes_home: str | Path, store: ByteMemStore) -> dict[str, dict[str, int]]:
    with canonical_snapshot(hermes_home) as canonical:
        with store.shadow_lock():
            return {
                target: store.reconcile(
                    target=target,
                    entries=data["entries"],
                    fingerprint=data["fingerprint"],
                )
                for target, data in canonical.items()
            }


def canonical_drift(hermes_home: str | Path, store: ByteMemStore) -> dict[str, Any]:
    canonical = read_canonical(hermes_home)
    active = store.list_events()
    result: dict[str, Any] = {}
    for target in ("memory", "user"):
        expected = {
            " ".join(entry.split())
            for entry in canonical[target]["entries"]
            if entry.strip() and not store.contains_likely_secret(entry)
        }
        observed = {row["content"] for row in active if row["target"] == target}
        result[target] = {
            "missing": len(expected - observed),
            "extra": len(observed - expected),
            "in_sync": expected == observed,
            "canonical_entries": len(expected),
            "active_events": len(observed),
        }
    return result
