#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from install import read_private_json, recover_interrupted_install
from lifecycle_config import compare_and_swap_provider, read_provider


def _absolute_without_resolving(path: str | Path) -> Path:
    return Path(os.path.abspath(Path(path).expanduser()))


def _user_home_for(home: Path) -> Path:
    parts = home.parts
    if ".hermes" in parts:
        return Path(*parts[:parts.index(".hermes")])
    return home.parent


def _require_directory_chain(base: Path, *parts: str) -> Path:
    for ancestor in reversed(base.parents):
        if ancestor == ancestor.parent:
            continue
        if ancestor.is_symlink():
            raise RuntimeError(f"managed directory ancestor must not be a symlink: {ancestor}")
        if ancestor.exists() and not ancestor.is_dir():
            raise RuntimeError(f"managed directory ancestor is not a directory: {ancestor}")
    current = base
    for index, part in enumerate(("", *parts)):
        if index:
            current = current / part
        if current.is_symlink() or not current.is_dir():
            raise RuntimeError(f"unsafe or missing managed directory: {current}")
    return current


def _read_provider(config_path: Path) -> str:
    return read_provider(config_path)


def _run_hermes(home: Path, args: list[str], config_mode: int) -> None:
    env = dict(os.environ)
    env["HERMES_HOME"] = str(home)
    result = subprocess.run(
        ["hermes", *args], env=env, text=True, capture_output=True,
        timeout=60, check=False,
    )
    config_path = home / "config.yaml"
    if config_path.exists():
        os.chmod(config_path, config_mode)
    if result.returncode != 0:
        raise RuntimeError(f"Hermes configuration command failed with exit {result.returncode}")


def _private_file_digest(path: Path, *, mode: int) -> str | None:
    if path.is_symlink():
        return None
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode) or stat.S_IMODE(opened.st_mode) != mode:
            return None
        digest = hashlib.sha256()
        while True:
            chunk = os.read(fd, 64 * 1024)
            if not chunk:
                break
            digest.update(chunk)
        current = path.stat(follow_symlinks=False)
        if current.st_dev != opened.st_dev or current.st_ino != opened.st_ino:
            return None
        return digest.hexdigest()
    except OSError:
        return None
    finally:
        os.close(fd)


def _tree_matches(root: Path, expected: dict[str, str]) -> bool:
    if root.is_symlink() or not root.is_dir():
        return False
    if stat.S_IMODE(root.stat(follow_symlinks=False).st_mode) != 0o700:
        return False
    normalized: dict[Path, str] = {}
    expected_dirs = {Path(".")}
    cache_stems: dict[Path, set[str]] = {}
    for relative, digest in expected.items():
        candidate = Path(str(relative))
        if candidate.is_absolute() or ".." in candidate.parts or candidate == Path("."):
            return False
        if len(str(digest)) != 64 or any(char not in "0123456789abcdef" for char in str(digest)):
            return False
        normalized[candidate] = str(digest)
        parent = candidate.parent
        while True:
            expected_dirs.add(parent)
            if parent == Path("."):
                break
            parent = parent.parent
        if candidate.suffix == ".py":
            cache_stems.setdefault(candidate.parent / "__pycache__", set()).add(candidate.stem)
    allowed_cache_dirs = set(cache_stems)
    for relative, digest in normalized.items():
        if _private_file_digest(root / relative, mode=0o600) != digest:
            return False
    for path in root.rglob("*"):
        if path.is_symlink():
            return False
        relative = path.relative_to(root)
        info = path.stat(follow_symlinks=False)
        if stat.S_ISDIR(info.st_mode):
            if stat.S_IMODE(info.st_mode) != 0o700:
                return False
            if relative not in expected_dirs and relative not in allowed_cache_dirs:
                return False
            continue
        if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600:
            return False
        if relative in normalized:
            continue
        stems = cache_stems.get(relative.parent, set())
        cache_tag = str(sys.implementation.cache_tag or "")
        if (
            relative.suffix == ".pyc"
            and 16 <= info.st_size <= 1024 * 1024
            and any(
                relative.name == f"{stem}.{cache_tag}.pyc"
                or re.fullmatch(
                    rf"{re.escape(stem)}\.{re.escape(cache_tag)}\.opt-[0-9]+\.pyc",
                    relative.name,
                )
                for stem in stems
                if cache_tag
            )
        ):
            continue
        return False
    return True


def _cli_matches(path: Path, digest: str) -> bool:
    return _private_file_digest(path, mode=0o700) == digest


def _fsync_directory(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write_state(path: Path, state: dict[str, Any]) -> None:
    temp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(state, handle, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
        os.chmod(path, 0o600)
        _fsync_directory(path.parent)
    finally:
        if temp.exists():
            temp.unlink()
            _fsync_directory(path.parent)


def uninstall(
    hermes_home: str | Path,
    *,
    deactivate: bool = True,
    purge: bool = False,
) -> dict[str, Any]:
    home = _absolute_without_resolving(hermes_home)
    _require_directory_chain(home)
    root = home / "bytemem"
    if root.is_symlink() or root != home / "bytemem":
        raise RuntimeError("refusing unsafe ByteMem data root")
    plugins_dir = _require_directory_chain(home, "plugins")
    expected_plugin = plugins_dir / "bytemem"
    cli_dir = _require_directory_chain(_user_home_for(home), ".local", "bin")
    expected_cli = cli_dir / "bytemem"
    config_path = home / "config.yaml"
    transaction_journal = home / ".bytemem-install-transaction.json"
    recovered_interrupted = transaction_journal.exists() or transaction_journal.is_symlink()
    if recovered_interrupted:
        recover_interrupted_install(
            home,
            config_path=config_path,
            plugin_dir=expected_plugin,
            cli_path=expected_cli,
        )

    state_path = root / "install.json"
    if not state_path.is_file() or state_path.is_symlink():
        if recovered_interrupted:
            return {
                "uninstalled": True,
                "deactivated": True,
                "config_unchanged_because_provider_changed": False,
                "purged": bool(purge),
                "data_preserved": False,
                "removed_plugin": True,
                "removed_cli": True,
                "previous_provider": None,
                "scheduled_job_id": None,
                "removed_scheduled_job": False,
                "recovered_interrupted_install": True,
            }
        raise RuntimeError(f"ByteMem install state not found: {state_path}")
    state = read_private_json(state_path, label="ByteMem uninstall manifest")

    plugin_dir = Path(str(state.get("plugin_dir") or ""))
    if plugin_dir != expected_plugin:
        raise RuntimeError("install manifest contains unexpected plugin path")
    cli_path = Path(str(state.get("cli_path") or ""))
    if cli_path != expected_cli:
        raise RuntimeError("install manifest contains unexpected CLI path")
    if (plugin_dir.exists() or plugin_dir.is_symlink()) and not _tree_matches(
        plugin_dir, dict(state.get("plugin_hashes") or {})
    ):
        raise RuntimeError("installed plugin differs from manifest; refusing recursive removal")
    if (cli_path.exists() or cli_path.is_symlink()) and not _cli_matches(
        cli_path, str(state.get("cli_hash") or "")
    ):
        raise RuntimeError("installed CLI differs from manifest; refusing removal")

    if config_path.is_symlink():
        raise RuntimeError("refusing symlinked Hermes config")
    config_mode = int(state.get("config_mode_before", 0o600))
    current_provider = _read_provider(config_path)
    restored = False
    skipped_config = False
    if deactivate and current_provider == "bytemem":
        previous = str(state.get("previous_provider") or "")
        restored = compare_and_swap_provider(
            config_path,
            expected="bytemem",
            replacement=previous,
            mode=config_mode,
        )
        if not restored:
            current_after_cas = _read_provider(config_path)
            if current_after_cas == "bytemem":
                raise RuntimeError(
                    "provider deactivation could not be verified; refusing to remove installed code"
                )
            skipped_config = True
    elif deactivate:
        skipped_config = True

    scheduled_job_id = state.get("scheduled_job_id")
    removed_scheduled_job = False

    if deactivate and scheduled_job_id:
        _run_hermes(home, ["cron", "remove", str(scheduled_job_id)], config_mode)
        state["scheduled_job_id"] = None
        _write_state(state_path, state)
        removed_scheduled_job = True

    plugin_present = plugin_dir.exists() or plugin_dir.is_symlink()
    cli_present = cli_path.exists() or cli_path.is_symlink()
    if plugin_present and not _tree_matches(
        plugin_dir, dict(state.get("plugin_hashes") or {})
    ):
        raise RuntimeError("installed plugin changed during uninstall; refusing recursive removal")
    if cli_present and not _cli_matches(cli_path, str(state.get("cli_hash") or "")):
        raise RuntimeError("installed CLI changed during uninstall; refusing removal")

    removed_plugin = False
    if plugin_present:
        shutil.rmtree(plugin_dir)
        removed_plugin = True

    removed_cli = False
    if cli_present:
        cli_path.unlink()
        removed_cli = True

    if purge:
        if root.is_symlink() or root.resolve() != (home / "bytemem").resolve():
            raise RuntimeError("refusing unsafe purge target")
        shutil.rmtree(root)
    else:
        state["uninstalled_at"] = time.time()
        _write_state(state_path, state)

    return {
        "uninstalled": True,
        "deactivated": restored,
        "config_unchanged_because_provider_changed": skipped_config,
        "purged": bool(purge),
        "data_preserved": not purge,
        "removed_plugin": removed_plugin,
        "removed_cli": removed_cli,
        "previous_provider": state.get("previous_provider") or None,
        "scheduled_job_id": scheduled_job_id,
        "removed_scheduled_job": removed_scheduled_job,
        "recovered_interrupted_install": recovered_interrupted,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Disable and remove ByteMem")
    parser.add_argument("--hermes-home", default=os.environ.get("HERMES_HOME", str(Path.home() / ".hermes")))
    parser.add_argument("--purge", action="store_true")
    parser.add_argument("--no-deactivate", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    result = uninstall(args.hermes_home, deactivate=not args.no_deactivate, purge=args.purge)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
