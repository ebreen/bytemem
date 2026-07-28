#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sqlite3
import stat
import time
import uuid
from pathlib import Path
from typing import Any

from bytemem.cli import import_builtins
from bytemem.config import authorize_scope, load_config, save_config
from bytemem.store import ByteMemStore
from lifecycle_config import compare_and_swap_provider, read_provider


def _fsync_directory(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write_private_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    temp = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2, sort_keys=True)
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


def read_private_json(path: Path, *, label: str) -> dict[str, Any]:
    if path.is_symlink():
        raise RuntimeError(f"refusing symlinked {label}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise RuntimeError(f"unable to safely open {label}") from exc
    try:
        opened = os.fstat(fd)
        if (
            not stat.S_ISREG(opened.st_mode)
            or stat.S_IMODE(opened.st_mode) != 0o600
            or opened.st_size > 1024 * 1024
        ):
            raise RuntimeError(f"{label} has unsafe type, mode, or size")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 64 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > 1024 * 1024:
                raise RuntimeError(f"{label} is too large")
            chunks.append(chunk)
        current = path.stat(follow_symlinks=False)
        if current.st_dev != opened.st_dev or current.st_ino != opened.st_ino:
            raise RuntimeError(f"{label} changed while being read")
    finally:
        os.close(fd)
    try:
        payload = json.loads(b"".join(chunks).decode("utf-8"))
    except (UnicodeError, ValueError, TypeError, OverflowError, RecursionError) as exc:
        raise RuntimeError(f"{label} is malformed") from exc
    if not isinstance(payload, dict):
        raise RuntimeError(f"{label} must contain an object")
    return payload


def _validate_existing_data_tree(root: Path) -> None:
    if root.is_symlink():
        raise RuntimeError(f"refusing symlinked ByteMem data root: {root}")
    if not root.exists():
        return
    if not root.is_dir():
        raise RuntimeError(f"ByteMem data root must be a directory: {root}")
    for path in root.rglob("*"):
        if path.is_symlink():
            raise RuntimeError(f"refusing symlink in ByteMem data root: {path}")
        if not (path.is_dir() or path.is_file()):
            raise RuntimeError(f"refusing non-regular ByteMem data path: {path}")


def _absolute_without_resolving(path: str | Path) -> Path:
    return Path(os.path.abspath(Path(path).expanduser()))


def _validate_regular_or_missing(path: Path, *, label: str) -> None:
    if path.is_symlink():
        raise RuntimeError(f"refusing symlinked {label}: {path}")
    if path.exists() and not path.is_file():
        raise RuntimeError(f"{label} must be a regular file: {path}")


def _ensure_directory_chain(base: Path, *parts: str) -> Path:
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
        if current.is_symlink():
            raise RuntimeError(f"refusing symlinked directory path: {current}")
        if current.exists():
            if not current.is_dir():
                raise RuntimeError(f"managed parent is not a directory: {current}")
            continue
        current.mkdir(mode=0o700)
    return current


def _validate_source_tree(package: Path) -> None:
    uid = os.getuid()
    for path in (package, *package.rglob("*")):
        if path.is_symlink():
            raise RuntimeError(f"source tree contains symlink: {path}")
        info = path.stat()
        if info.st_uid != uid:
            raise RuntimeError(f"source path has unexpected owner: {path}")
        if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise RuntimeError(f"source path is group/world-writable: {path}")


def _tree_hashes(root: Path) -> dict[str, str]:
    if root.is_symlink() or not root.is_dir():
        raise RuntimeError(f"installed tree must be a regular non-symlink directory: {root}")
    if stat.S_IMODE(root.stat(follow_symlinks=False).st_mode) != 0o700:
        raise RuntimeError(f"installed tree directory has unsafe mode: {root}")
    hashes: dict[str, str] = {}
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            raise RuntimeError(f"installed tree contains symlink: {path}")
        info = path.stat(follow_symlinks=False)
        if stat.S_ISDIR(info.st_mode):
            if stat.S_IMODE(info.st_mode) != 0o700:
                raise RuntimeError(f"installed tree directory has unsafe mode: {path}")
            continue
        if not stat.S_ISREG(info.st_mode):
            raise RuntimeError(f"installed tree contains non-regular object: {path}")
        if stat.S_IMODE(info.st_mode) != 0o600:
            raise RuntimeError(f"installed tree file has unsafe mode: {path}")
        hashes[str(path.relative_to(root))] = hashlib.sha256(path.read_bytes()).hexdigest()
    return hashes


def _scope_key_identity(path: Path) -> dict[str, int]:
    if path.is_symlink() or not path.is_file():
        raise RuntimeError("committed ByteMem data root is incomplete: missing scope.key")
    info = path.stat(follow_symlinks=False)
    if not stat.S_ISREG(info.st_mode) or info.st_size != 32:
        raise RuntimeError("committed ByteMem data root is incomplete: invalid scope.key")
    return {
        "device": int(info.st_dev),
        "inode": int(info.st_ino),
        "size": int(info.st_size),
        "mtime_ns": int(info.st_mtime_ns),
        "ctime_ns": int(info.st_ctime_ns),
    }


def _validate_committed_data_root(root: Path, *, require_scope: bool) -> None:
    _validate_existing_data_tree(root)
    if not root.is_dir():
        raise RuntimeError("committed ByteMem data root is incomplete: root is missing")
    for path in (root, *root.rglob("*")):
        expected_mode = 0o700 if path.is_dir() else 0o600
        if stat.S_IMODE(path.stat(follow_symlinks=False).st_mode) != expected_mode:
            raise RuntimeError(f"committed ByteMem data root is incomplete: unsafe mode on {path.name}")
    required = {
        "memory.db": root / "memory.db",
        "config.json": root / "config.json",
        "install.json": root / "install.json",
    }
    for label, path in required.items():
        if path.is_symlink() or not path.is_file():
            raise RuntimeError(f"committed ByteMem data root is incomplete: missing {label}")
    try:
        config = json.loads(required["config.json"].read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError, TypeError) as exc:
        raise RuntimeError("committed ByteMem data root is incomplete: invalid config.json") from exc
    if not isinstance(config, dict):
        raise RuntimeError("committed ByteMem data root is incomplete: invalid config.json")
    scopes = config.get("allowed_scopes")
    valid_scopes = (
        isinstance(scopes, list)
        and all(
            isinstance(value, str)
            and len(value) == 64
            and all(char in "0123456789abcdef" for char in value)
            for value in scopes
        )
    )
    if not valid_scopes or (require_scope and not scopes):
        raise RuntimeError("committed ByteMem data root is incomplete: invalid owner scope")
    key_path = root / "scope.key"
    if scopes or require_scope:
        if key_path.is_symlink() or not key_path.is_file() or key_path.stat().st_size != 32:
            raise RuntimeError("committed ByteMem data root is incomplete: missing scope.key")
    db_path = required["memory.db"]
    expected_tables = {
        "events", "events_fts", "write_audit", "retrieval_audit",
        "retrieval_candidate", "canonical_state",
    }
    try:
        conn = sqlite3.connect(f"{db_path.as_uri()}?mode=ro", uri=True, timeout=0.05)
        try:
            integrity = str(conn.execute("PRAGMA quick_check").fetchone()[0])
            version = int(conn.execute("PRAGMA user_version").fetchone()[0])
            tables = {
                str(row[0])
                for row in conn.execute("SELECT name FROM sqlite_master WHERE type IN ('table','view')")
            }
        finally:
            conn.close()
    except (OSError, sqlite3.Error, TypeError, ValueError, IndexError) as exc:
        raise RuntimeError("committed ByteMem data root is incomplete: unreadable memory.db") from exc
    if integrity != "ok" or version != 3 or not expected_tables.issubset(tables):
        raise RuntimeError("committed ByteMem data root is incomplete: invalid memory.db")


def _secure_tree(root: Path) -> None:
    for path in (root, *root.rglob("*")):
        if path.is_symlink():
            raise RuntimeError(f"installed tree contains symlink: {path}")
        os.chmod(path, 0o700 if path.is_dir() else 0o600)


def _write_cli_wrapper(path: Path, plugins_dir: Path) -> str:
    payload = (
        "#!/usr/bin/env python3\n"
        "import sys\n"
        f"sys.path.insert(0, {str(plugins_dir)!r})\n"
        "from bytemem.cli import main\n"
        "raise SystemExit(main())\n"
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink() or path.exists():
        raise RuntimeError(f"refusing to replace existing CLI path: {path}")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o700)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
    except Exception:
        path.unlink(missing_ok=True)
        raise
    return hashlib.sha256(payload.encode()).hexdigest()


def _repair_manifest_runtime(
    package: Path,
    *,
    plugins_dir: Path,
    plugin_dir: Path,
    expected_hashes: dict[str, str],
    cli_path: Path,
    expected_cli_hash: str,
) -> None:
    token = uuid.uuid4().hex
    plugin_stage = plugins_dir / f".bytemem-repair-{token}"
    plugin_backup = plugins_dir / f".bytemem-damaged-{token}"
    cli_stage = cli_path.with_name(f".{cli_path.name}.repair-{token}")
    try:
        shutil.copytree(package, plugin_stage, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        _secure_tree(plugin_stage)
        if _tree_hashes(plugin_stage) != expected_hashes:
            raise RuntimeError("source plugin no longer matches the install manifest")
        if plugin_dir.is_symlink():
            raise RuntimeError("refusing to repair a symlinked plugin")
        if plugin_dir.exists():
            plugin_dir.rename(plugin_backup)
        try:
            plugin_stage.rename(plugin_dir)
        except Exception:
            if plugin_backup.exists() and not plugin_dir.exists():
                plugin_backup.rename(plugin_dir)
            raise
        if plugin_backup.exists():
            shutil.rmtree(plugin_backup)

        actual_cli_hash = _write_cli_wrapper(cli_stage, plugins_dir)
        if actual_cli_hash != expected_cli_hash:
            raise RuntimeError("generated CLI no longer matches the install manifest")
        os.replace(cli_stage, cli_path)
        os.chmod(cli_path, 0o700)
    finally:
        if plugin_stage.exists() and not plugin_stage.is_symlink():
            shutil.rmtree(plugin_stage)
        if plugin_backup.exists() and not plugin_backup.is_symlink():
            shutil.rmtree(plugin_backup)
        cli_stage.unlink(missing_ok=True)


def _user_home_for(home: Path) -> Path:
    parts = home.parts
    if ".hermes" in parts:
        return Path(*parts[:parts.index(".hermes")])
    return home.parent


def recover_interrupted_install(
    home: Path,
    *,
    config_path: Path,
    plugin_dir: Path,
    cli_path: Path,
) -> None:
    journal = home / ".bytemem-install-transaction.json"
    if journal.is_symlink():
        raise RuntimeError("refusing symlinked ByteMem install transaction journal")
    if not journal.exists():
        return
    if not journal.is_file():
        raise RuntimeError("ByteMem install transaction journal is not a regular file")
    transaction = read_private_json(journal, label="ByteMem install transaction journal")
    token = str(transaction.get("transaction_id") or "")
    if len(token) != 32 or any(char not in "0123456789abcdef" for char in token):
        raise RuntimeError("invalid ByteMem install transaction identifier")

    expected_paths = {
        "root": home / "bytemem",
        "data_stage": home / f".bytemem-data-stage-{token}",
        "data_rollback": home / f".bytemem-data-rollback-{token}",
        "plugin_stage": plugin_dir.parent / f".bytemem-stage-{token}",
        "cli_stage": cli_path.with_name(f".{cli_path.name}.stage-{token}"),
        "plugin_dir": plugin_dir,
        "cli_path": cli_path,
    }
    for key, expected in expected_paths.items():
        if Path(str(transaction.get(key) or "")) != expected:
            raise RuntimeError(f"install transaction contains unexpected {key} path")

    if str(transaction.get("phase") or "") == "committed":
        root = expected_paths["root"]
        _validate_committed_data_root(
            root,
            require_scope=bool(transaction.get("activate_requested")),
        )
        expected_key_identity = transaction.get("scope_key_identity")
        key_path = root / "scope.key"
        if key_path.exists():
            if not isinstance(expected_key_identity, dict) or _scope_key_identity(key_path) != expected_key_identity:
                raise RuntimeError("committed ByteMem data root is incomplete: scope.key changed")
        elif expected_key_identity is not None:
            raise RuntimeError("committed ByteMem data root is incomplete: missing scope.key")
        state_path = root / "install.json"
        if state_path.is_symlink() or not state_path.is_file():
            raise RuntimeError("committed ByteMem install has no safe manifest")
        state = read_private_json(state_path, label="committed ByteMem install manifest")
        expected_hashes = dict(transaction.get("plugin_hashes") or {})
        expected_cli_hash = str(transaction.get("cli_hash") or "")
        if (
            state.get("transaction_id") != token
            or dict(state.get("plugin_hashes") or {}) != expected_hashes
            or str(state.get("cli_hash") or "") != expected_cli_hash
            or not expected_hashes
            or not expected_cli_hash
        ):
            raise RuntimeError("committed ByteMem install manifest does not match its journal")
        if plugin_dir.is_symlink() or not plugin_dir.is_dir() or _tree_hashes(plugin_dir) != expected_hashes:
            raise RuntimeError("committed ByteMem plugin is incomplete")
        if (
            cli_path.is_symlink()
            or not cli_path.is_file()
            or stat.S_IMODE(cli_path.stat(follow_symlinks=False).st_mode) != 0o700
            or hashlib.sha256(cli_path.read_bytes()).hexdigest() != expected_cli_hash
        ):
            raise RuntimeError("committed ByteMem CLI is incomplete")
        if bool(transaction.get("activate_requested")) and read_provider(config_path) != "bytemem":
            raise RuntimeError("committed ByteMem activation is not selected")
        for key in ("data_stage", "data_rollback", "plugin_stage"):
            path = expected_paths[key]
            if path.exists() or path.is_symlink():
                if path.is_symlink() or not path.is_dir():
                    raise RuntimeError(f"unsafe committed install cleanup path: {path}")
                shutil.rmtree(path)
        cli_stage = expected_paths["cli_stage"]
        if cli_stage.exists() or cli_stage.is_symlink():
            if cli_stage.is_symlink() or not cli_stage.is_file():
                raise RuntimeError(f"unsafe committed CLI cleanup path: {cli_stage}")
            cli_stage.unlink()
        journal.unlink()
        _fsync_directory(journal.parent)
        return

    try:
        current_provider = read_provider(config_path)
    except Exception:
        if bool(transaction.get("activate_requested")):
            raise RuntimeError("cannot verify provider while recovering interrupted install")
        current_provider = ""
    if current_provider == "bytemem":
        restored = compare_and_swap_provider(
            config_path,
            expected="bytemem",
            replacement=str(transaction.get("previous_provider") or ""),
            mode=int(transaction.get("config_mode", 0o600)),
        )
        if not restored and read_provider(config_path) == "bytemem":
            raise RuntimeError("interrupted ByteMem activation still selects bytemem")

    expected_hashes = dict(transaction.get("plugin_hashes") or {})
    if plugin_dir.exists() or plugin_dir.is_symlink():
        if plugin_dir.is_symlink() or not expected_hashes or _tree_hashes(plugin_dir) != expected_hashes:
            raise RuntimeError("interrupted ByteMem plugin differs from transaction journal")
        shutil.rmtree(plugin_dir)
    expected_cli_hash = str(transaction.get("cli_hash") or "")
    if cli_path.exists() or cli_path.is_symlink():
        if (
            cli_path.is_symlink()
            or not cli_path.is_file()
            or not expected_cli_hash
            or hashlib.sha256(cli_path.read_bytes()).hexdigest() != expected_cli_hash
        ):
            raise RuntimeError("interrupted ByteMem CLI differs from transaction journal")
        cli_path.unlink()

    root = expected_paths["root"]
    data_rollback = expected_paths["data_rollback"]
    if data_rollback.exists() or data_rollback.is_symlink():
        _validate_existing_data_tree(data_rollback)
        if root.exists() or root.is_symlink():
            _validate_existing_data_tree(root)
            state_path = root / "install.json"
            if state_path.is_symlink() or not state_path.is_file():
                raise RuntimeError("cannot identify interrupted ByteMem data root")
            state = read_private_json(state_path, label="interrupted ByteMem install manifest")
            if state.get("transaction_id") != token:
                raise RuntimeError("refusing to replace data root not owned by interrupted install")
            shutil.rmtree(root)
        data_rollback.rename(root)
    elif root.exists() and not bool(transaction.get("prior_root_existed")):
        _validate_existing_data_tree(root)
        state_path = root / "install.json"
        if state_path.is_file() and not state_path.is_symlink():
            state = read_private_json(state_path, label="interrupted ByteMem install manifest")
            if state.get("transaction_id") == token:
                shutil.rmtree(root)

    for key in ("data_stage", "plugin_stage"):
        path = expected_paths[key]
        if path.exists() or path.is_symlink():
            if path.is_symlink() or not path.is_dir():
                raise RuntimeError(f"unsafe interrupted install path: {path}")
            shutil.rmtree(path)
    cli_stage = expected_paths["cli_stage"]
    if cli_stage.exists() or cli_stage.is_symlink():
        if cli_stage.is_symlink() or not cli_stage.is_file():
            raise RuntimeError(f"unsafe interrupted CLI stage: {cli_stage}")
        cli_stage.unlink()
    journal.unlink()
    _fsync_directory(journal.parent)


def record_scheduled_job(hermes_home: str | Path, job_id: str) -> None:
    home = Path(hermes_home).expanduser().resolve()
    state_path = home / "bytemem" / "install.json"
    if state_path.is_symlink() or not state_path.is_file():
        raise RuntimeError("ByteMem install state is unavailable")
    state = read_private_json(state_path, label="ByteMem install state")
    state["scheduled_job_id"] = str(job_id)
    _write_private_json(state_path, state)


def install(
    hermes_home: str | Path,
    *,
    project_root: str | Path,
    activate: bool = True,
    scope_platform: str = "",
    scope_user_id: str = "",
    scope_chat_id: str = "",
) -> dict[str, Any]:
    home = _absolute_without_resolving(hermes_home)
    project = Path(project_root).expanduser().resolve()
    package = project / "bytemem"
    if not (package / "__init__.py").is_file():
        raise RuntimeError(f"invalid ByteMem project root: {project}")
    if activate and (not scope_platform or not scope_user_id or not scope_chat_id):
        raise RuntimeError("activation requires an explicit owner scope")
    _validate_source_tree(package)

    _ensure_directory_chain(home)
    root = home / "bytemem"
    _validate_existing_data_tree(root)
    config_path = home / "config.yaml"
    _validate_regular_or_missing(config_path, label="Hermes config")
    if activate and not config_path.exists():
        raise RuntimeError("activation requires an existing Hermes config")

    plugins_dir = _ensure_directory_chain(home, "plugins")
    plugin_dir = plugins_dir / "bytemem"
    cli_parent = _ensure_directory_chain(_user_home_for(home), ".local", "bin")
    cli_path = cli_parent / "bytemem"
    recover_interrupted_install(
        home,
        config_path=config_path,
        plugin_dir=plugin_dir,
        cli_path=cli_path,
    )
    _validate_existing_data_tree(root)
    _validate_regular_or_missing(config_path, label="Hermes config")
    config_mode = stat.S_IMODE(config_path.stat().st_mode) if config_path.exists() else 0o600
    previous_provider = read_provider(config_path)
    if activate and previous_provider == "bytemem":
        raise RuntimeError("memory.provider already selects bytemem but no managed plugin is installed")
    if plugin_dir.is_symlink() or plugin_dir.exists():
        raise RuntimeError(f"refusing to replace existing plugin path: {plugin_dir}")
    if cli_path.is_symlink() or cli_path.exists():
        raise RuntimeError(f"refusing to replace existing CLI path: {cli_path}")

    token = uuid.uuid4().hex
    data_stage = home / f".bytemem-data-stage-{token}"
    data_rollback = home / f".bytemem-data-rollback-{token}"
    plugin_stage: Path | None = plugins_dir / f".bytemem-stage-{token}"
    cli_stage = cli_path.with_name(f".{cli_path.name}.stage-{token}")
    transaction_path = home / ".bytemem-install-transaction.json"
    transaction: dict[str, Any] = {
        "transaction_id": token,
        "phase": "prepared",
        "activate_requested": bool(activate),
        "previous_provider": previous_provider,
        "config_mode": config_mode,
        "prior_root_existed": root.exists(),
        "root": str(root),
        "data_stage": str(data_stage),
        "data_rollback": str(data_rollback),
        "plugin_stage": str(plugin_stage),
        "cli_stage": str(cli_stage),
        "plugin_dir": str(plugin_dir),
        "cli_path": str(cli_path),
        "plugin_hashes": {},
        "cli_hash": "",
    }
    _write_private_json(transaction_path, transaction)
    plugin_installed = False
    cli_installed = False
    data_swapped = False
    prior_data_moved = False
    imported: dict[str, int] = {}
    hashes: dict[str, str] = {}
    cli_hash = ""
    backup_path = None
    config_hash = None

    try:
        if root.exists():
            shutil.copytree(root, data_stage)
        else:
            data_stage.mkdir(mode=0o700, parents=True)
        _secure_tree(data_stage)

        store = ByteMemStore(data_stage)
        config = load_config(data_stage)
        store.initialize(
            retention_days=int(config["audit_retention_days"]),
            max_rows=int(config["audit_max_rows"]),
        )
        save_config(data_stage, config)
        if scope_platform and scope_user_id and scope_chat_id:
            authorize_scope(data_stage, scope_platform, scope_user_id, scope_chat_id)

        imported = import_builtins(home, store)

        shutil.copytree(package, plugin_stage, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        _secure_tree(plugin_stage)
        hashes = _tree_hashes(plugin_stage)
        transaction["phase"] = "publishing-plugin"
        transaction["plugin_hashes"] = hashes
        _write_private_json(transaction_path, transaction)
        plugin_stage.rename(plugin_dir)
        plugin_stage = None
        plugin_installed = True
        transaction["phase"] = "plugin-published"
        _write_private_json(transaction_path, transaction)

        cli_hash = _write_cli_wrapper(cli_stage, plugins_dir)
        transaction["phase"] = "publishing-cli"
        transaction["cli_hash"] = cli_hash
        _write_private_json(transaction_path, transaction)
        cli_stage.rename(cli_path)
        cli_installed = True
        transaction["phase"] = "cli-published"
        _write_private_json(transaction_path, transaction)
        state = {
            "transaction_id": token,
            "installed_at": time.time(),
            "project_root": str(project),
            "plugin_dir": str(plugin_dir),
            "plugin_hashes": hashes,
            "cli_path": str(cli_path),
            "cli_hash": cli_hash,
            "previous_provider": previous_provider,
            "config_hash_before": config_hash,
            "config_mode_before": config_mode,
            "config_backup": backup_path,
            "scheduled_job_id": None,
            "shadow_only": True,
        }
        _write_private_json(data_stage / "install.json", state)

        scope_key = data_stage / "scope.key"
        transaction["scope_key_identity"] = (
            _scope_key_identity(scope_key) if scope_key.exists() else None
        )
        transaction["phase"] = "swapping-data"
        _write_private_json(transaction_path, transaction)
        if root.exists():
            root.rename(data_rollback)
            prior_data_moved = True
        data_stage.rename(root)
        data_swapped = True
        transaction["phase"] = "data-published"
        _write_private_json(transaction_path, transaction)

        if activate:
            transaction["phase"] = "activating"
            _write_private_json(transaction_path, transaction)
        if activate and not compare_and_swap_provider(
            config_path,
            expected=previous_provider,
            replacement="bytemem",
            mode=config_mode,
        ):
            raise RuntimeError("Hermes provider changed concurrently; activation was not applied")
        if activate:
            transaction["phase"] = "activated"
            _write_private_json(transaction_path, transaction)

        transaction["phase"] = "committed"
        _write_private_json(transaction_path, transaction)
        if prior_data_moved:
            shutil.rmtree(data_rollback)
            prior_data_moved = False
        transaction_path.unlink()
        _fsync_directory(transaction_path.parent)
    except Exception as exc:
        if str(transaction.get("phase") or "") == "committed":
            raise RuntimeError(
                "ByteMem installation committed but cleanup was interrupted; rerun install or uninstall to recover"
            ) from exc
        config_recovered = True
        current_provider_after_failure: str | None = None
        try:
            current_provider_after_failure = read_provider(config_path)
            if activate and current_provider_after_failure == "bytemem":
                config_recovered = compare_and_swap_provider(
                    config_path,
                    expected="bytemem",
                    replacement=previous_provider,
                    mode=config_mode,
                )
                if config_recovered:
                    current_provider_after_failure = previous_provider
        except Exception:
            config_recovered = False

        if (
            activate
            and data_swapped
            and not config_recovered
            and current_provider_after_failure in {None, "bytemem"}
        ):
            _repair_manifest_runtime(
                package,
                plugins_dir=plugins_dir,
                plugin_dir=plugin_dir,
                expected_hashes=hashes,
                cli_path=cli_path,
                expected_cli_hash=cli_hash,
            )
            state["activation_recovery_required"] = True
            state["rollback_data_path"] = str(data_rollback) if prior_data_moved else None
            _write_private_json(root / "install.json", state)
            transaction["phase"] = "recovery-required"
            _write_private_json(transaction_path, transaction)
            raise RuntimeError(
                "ByteMem installation failed and provider rollback could not be verified; "
                "managed files were retained to avoid a configured-but-missing provider"
            ) from exc

        if plugin_stage is not None and plugin_stage.exists() and not plugin_stage.is_symlink():
            shutil.rmtree(plugin_stage)
        if cli_stage.exists() and not cli_stage.is_symlink():
            cli_stage.unlink()
        if cli_installed and cli_path.is_file() and not cli_path.is_symlink():
            cli_path.unlink()
        if plugin_installed and plugin_dir.is_dir() and not plugin_dir.is_symlink():
            shutil.rmtree(plugin_dir)
        if data_swapped and root.exists() and not root.is_symlink():
            shutil.rmtree(root)
        if prior_data_moved and data_rollback.exists() and not data_rollback.is_symlink():
            data_rollback.rename(root)
            prior_data_moved = False
        if data_stage.exists() and not data_stage.is_symlink():
            shutil.rmtree(data_stage)
        if data_rollback.exists() and not data_rollback.is_symlink():
            shutil.rmtree(data_rollback)
        if transaction_path.exists():
            transaction_path.unlink()
            _fsync_directory(transaction_path.parent)
        raise

    return {
        "installed": True,
        "activated": bool(activate),
        "shadow_only": True,
        "plugin_dir": str(plugin_dir),
        "cli_path": str(cli_path),
        "data_root": str(root),
        "imported": imported,
        "previous_provider": previous_provider or None,
        "config_backup": backup_path or None,
    }

def main() -> int:
    parser = argparse.ArgumentParser(description="Install ByteMem shadow provider")
    parser.add_argument("--hermes-home", default=os.environ.get("HERMES_HOME", str(Path.home() / ".hermes")))
    parser.add_argument("--no-activate", action="store_true")
    parser.add_argument("--scope-platform", default="")
    parser.add_argument("--scope-user-id", default="")
    parser.add_argument("--scope-chat-id", default="")
    args = parser.parse_args()
    result = install(
        args.hermes_home,
        project_root=Path(__file__).resolve().parent,
        activate=not args.no_activate,
        scope_platform=args.scope_platform,
        scope_user_id=args.scope_user_id,
        scope_chat_id=args.scope_chat_id,
    )
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
