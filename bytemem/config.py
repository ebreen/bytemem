from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path
from typing import Any

DEFAULT_CONFIG: dict[str, Any] = {
    "mode": "shadow",
    "max_results": 8,
    "max_chars": 6000,
    "audit_retention_days": 30,
    "audit_max_rows": 5000,
    "allowed_scopes": [],
}


def _validate_root(root_path: Path) -> None:
    for ancestor in reversed(root_path.parents):
        if ancestor == ancestor.parent:
            continue
        if ancestor.is_symlink():
            raise RuntimeError(f"ByteMem root ancestor must not be a symlink: {ancestor}")
        if ancestor.exists() and not ancestor.is_dir():
            raise RuntimeError(f"ByteMem root ancestor must be a directory: {ancestor}")
    if root_path.is_symlink():
        raise RuntimeError(f"ByteMem root must not be a symlink: {root_path}")
    if root_path.exists() and not root_path.is_dir():
        raise RuntimeError(f"ByteMem root must be a directory: {root_path}")


def load_config(root: str | Path) -> dict[str, Any]:
    root_path = Path(root).expanduser()
    _validate_root(root_path)
    if root_path.exists():
        os.chmod(root_path, 0o700)
    path = root_path / "config.json"
    config = dict(DEFAULT_CONFIG)
    if path.is_symlink():
        raise RuntimeError(f"ByteMem config must not be a symlink: {path}")
    if path.exists():
        if not path.is_file():
            raise RuntimeError(f"ByteMem config must be a regular file: {path}")
        os.chmod(path, 0o600)
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                config.update(loaded)
        except (OSError, ValueError, TypeError):
            return dict(DEFAULT_CONFIG)
    try:
        return load_validated(config)
    except (ValueError, TypeError, OverflowError):
        return dict(DEFAULT_CONFIG)


def save_config(root: str | Path, values: dict[str, Any]) -> Path:
    root_path = Path(root).expanduser()
    _validate_root(root_path)
    root_path.mkdir(parents=True, exist_ok=True)
    os.chmod(root_path, 0o700)
    path = root_path / "config.json"
    if path.is_symlink():
        raise RuntimeError(f"ByteMem config must not be a symlink: {path}")
    config = dict(DEFAULT_CONFIG)
    config.update(values)
    config = load_validated(config)
    temp = root_path / f".config.{os.getpid()}.tmp"
    payload = json.dumps(config, indent=2, sort_keys=True) + "\n"
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
        os.chmod(path, 0o600)
    finally:
        if temp.exists():
            temp.unlink()
    return path


def load_validated(values: dict[str, Any]) -> dict[str, Any]:
    # The trial build is shadow-only. Every other value fails closed.
    mode = "shadow"
    scopes = values.get("allowed_scopes", [])
    if not isinstance(scopes, list):
        scopes = []
    clean_scopes = sorted({
        str(value) for value in scopes
        if isinstance(value, str) and len(value) == 64 and all(ch in "0123456789abcdef" for ch in value)
    })
    return {
        "mode": mode,
        "max_results": max(1, min(20, int(values.get("max_results", 8)))),
        "max_chars": max(128, min(12000, int(values.get("max_chars", 6000)))),
        "audit_retention_days": max(1, min(90, int(values.get("audit_retention_days", 30)))),
        "audit_max_rows": max(100, min(20000, int(values.get("audit_max_rows", 5000)))),
        "allowed_scopes": clean_scopes,
    }


def write_private_key(root: str | Path, filename: str = "scope.key") -> Path:
    root_path = Path(root).expanduser()
    _validate_root(root_path)
    root_path.mkdir(parents=True, exist_ok=True)
    os.chmod(root_path, 0o700)
    path = root_path / filename
    if path.is_symlink():
        raise RuntimeError(f"ByteMem key must not be a symlink: {path}")
    if not path.exists():
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            pass
        else:
            with os.fdopen(fd, "wb") as handle:
                handle.write(os.urandom(32))
                handle.flush()
                os.fsync(handle.fileno())
    if path.is_symlink() or not path.is_file():
        raise RuntimeError(f"ByteMem key must be a regular file: {path}")
    os.chmod(path, 0o600)
    if path.stat().st_size != 32:
        raise RuntimeError("ByteMem scope key has an invalid size")
    return path


def scope_digest(root: str | Path, platform: str, user_id: str, chat_id: str) -> str:
    key_path = write_private_key(root)
    key = key_path.read_bytes()
    payload = f"{str(platform).casefold()}\0{str(user_id)}\0{str(chat_id)}".encode("utf-8")
    return hmac.new(key, payload, hashlib.sha256).hexdigest()


def authorize_scope(root: str | Path, platform: str, user_id: str, chat_id: str) -> str:
    if not str(platform).strip() or not str(user_id).strip() or not str(chat_id).strip():
        raise ValueError("platform, user_id, and chat_id are required")
    digest = scope_digest(root, platform, user_id, chat_id)
    config = load_config(root)
    config["allowed_scopes"] = sorted(set(config.get("allowed_scopes", [])) | {digest})
    save_config(root, config)
    return digest
