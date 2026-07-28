from __future__ import annotations

import ctypes
import fcntl
import json
import os
import stat
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable

import yaml


def read_provider(config_path: str | Path) -> str:
    path = Path(config_path)
    _validate_parent(path)
    with _cas_operation_lock(path):
        return _read_provider_locked(path)


def _read_provider_locked(path: Path) -> str:
    _recover_interrupted_cas(path)
    raw = _read_config_bytes(path)
    if raw is None:
        return ""
    try:
        data = yaml.safe_load(raw.decode("utf-8")) or {}
    except (OSError, UnicodeError, yaml.YAMLError, ValueError, TypeError) as exc:
        raise RuntimeError("Hermes config is not readable YAML") from exc
    if not isinstance(data, dict):
        return ""
    memory = data.get("memory")
    return str((memory if isinstance(memory, dict) else {}).get("provider") or "")


def _read_config_bytes(path: Path) -> bytes | None:
    if path.is_symlink():
        raise RuntimeError(f"Hermes config must not be a symlink: {path}")
    if not path.exists():
        return None
    if not path.is_file():
        raise RuntimeError(f"Hermes config must be a regular file: {path}")
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise RuntimeError("Hermes config cannot be opened safely") from exc
    try:
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode):
            raise RuntimeError(f"Hermes config must be a regular file: {path}")
        chunks: list[bytes] = []
        while True:
            chunk = os.read(fd, 64 * 1024)
            if not chunk:
                break
            chunks.append(chunk)
        if not _same_inode(path, opened):
            raise RuntimeError("Hermes config changed while being read")
        return b"".join(chunks)
    finally:
        os.close(fd)


def _provider_from_raw(raw: bytes | None) -> str:
    if raw is None:
        return ""
    try:
        data = yaml.safe_load(raw.decode("utf-8")) or {}
    except (UnicodeError, yaml.YAMLError, ValueError, TypeError) as exc:
        raise RuntimeError("Hermes config is not readable YAML") from exc
    memory = data.get("memory") if isinstance(data, dict) else {}
    return str((memory if isinstance(memory, dict) else {}).get("provider") or "")


def _provider_payload(raw: bytes, replacement: str) -> bytes:
    try:
        data: Any = yaml.safe_load(raw.decode("utf-8")) or {}
    except (UnicodeError, yaml.YAMLError, ValueError, TypeError) as exc:
        raise RuntimeError("Hermes config is not readable YAML") from exc
    if not isinstance(data, dict):
        data = {}
    memory = data.get("memory")
    if not isinstance(memory, dict):
        memory = {}
        data["memory"] = memory
    if replacement:
        memory["provider"] = replacement
    else:
        memory.pop("provider", None)
    return yaml.safe_dump(data, sort_keys=False).encode("utf-8")


def _same_inode(path: Path, opened: os.stat_result) -> bool:
    try:
        current = path.stat(follow_symlinks=False)
    except FileNotFoundError:
        return False
    return current.st_dev == opened.st_dev and current.st_ino == opened.st_ino


def _validate_parent(path: Path) -> None:
    parent = path.parent
    for candidate in (*reversed(parent.parents), parent):
        if candidate == candidate.parent:
            continue
        if candidate.is_symlink() or (candidate.exists() and not candidate.is_dir()):
            raise RuntimeError(f"Hermes config parent must be a regular non-symlink directory: {candidate}")
    if not parent.is_dir():
        raise RuntimeError(f"Hermes config parent does not exist: {parent}")


@contextmanager
def _cas_operation_lock(path: Path):
    lock = path.parent / ".bytemem-provider-cas.lock"
    if lock.is_symlink() or (lock.exists() and not lock.is_file()):
        raise RuntimeError("provider CAS lock must be a regular non-symlink file")
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(lock, flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _private_temp(path: Path, payload: bytes, mode: int = 0o600) -> tuple[Path, os.stat_result]:
    # This inode contains a complete Hermes configuration. Keep it private for
    # its entire lifetime; the requested live-file mode is restored only after
    # the temporary name has been removed.
    del mode
    temp = path.with_name(f".{path.name}.bytemem-{uuid.uuid4().hex}.tmp")
    flags = os.O_RDWR | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(temp, flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        _write_all(fd, payload)
        os.fsync(fd)
        info = os.fstat(fd)
    except Exception:
        os.close(fd)
        temp.unlink(missing_ok=True)
        _fsync_directory(path.parent)
        raise
    os.close(fd)
    return temp, info


def _chmod_regular(path: Path, mode: int) -> None:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise RuntimeError(f"refusing to chmod non-regular config object: {path}")
        os.fchmod(fd, int(mode) & 0o777)
        os.fsync(fd)
    finally:
        os.close(fd)


def _fsync_directory(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _cas_journal_path(path: Path) -> Path:
    return path.with_name(f".{path.name}.bytemem-cas.json")


def _write_cas_journal(
    path: Path,
    *,
    temp: Path,
    expected: str,
    replacement: str,
    original_exists: bool,
    original_mode: int | None = None,
    replacement_mode: int = 0o600,
) -> Path:
    journal = _cas_journal_path(path)
    if journal.is_symlink() or (journal.exists() and not journal.is_file()):
        raise RuntimeError("unsafe provider CAS recovery journal")
    payload = json.dumps(
        {
            "version": 2,
            "temp_name": temp.name,
            "expected": str(expected),
            "replacement": str(replacement),
            "original_exists": bool(original_exists),
            "original_mode": None if original_mode is None else int(original_mode) & 0o777,
            "replacement_mode": int(replacement_mode) & 0o777,
        },
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    stage = journal.with_name(f".{journal.name}.{uuid.uuid4().hex}.tmp")
    fd = os.open(stage, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        os.fchmod(fd, 0o600)
        _write_all(fd, payload)
        os.fsync(fd)
    except Exception:
        os.close(fd)
        if stage.exists():
            stage.unlink()
            _fsync_directory(path.parent)
        raise
    else:
        os.close(fd)
    try:
        os.replace(stage, journal)
        os.chmod(journal, 0o600)
        _fsync_directory(path.parent)
    finally:
        if stage.exists():
            stage.unlink()
            _fsync_directory(path.parent)
    return journal


def _remove_cas_journal(path: Path) -> None:
    journal = _cas_journal_path(path)
    if journal.exists():
        if journal.is_symlink() or not journal.is_file():
            raise RuntimeError("unsafe provider CAS recovery journal")
        journal.unlink()
        _fsync_directory(path.parent)


def _recover_interrupted_cas(path: Path) -> None:
    journal = _cas_journal_path(path)
    if journal.is_symlink():
        raise RuntimeError("refusing symlinked provider CAS recovery journal")
    if not journal.exists():
        return
    if not journal.is_file():
        raise RuntimeError("provider CAS recovery journal is not a regular file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(journal, flags)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        opened = os.fstat(fd)
        if stat.S_IMODE(opened.st_mode) != 0o600 or opened.st_size > 64 * 1024:
            raise RuntimeError("provider CAS recovery journal has unsafe mode or size")
        raw = b""
        while True:
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            raw += chunk
        if not _same_inode(journal, opened):
            raise RuntimeError("provider CAS recovery journal changed while being read")
        try:
            state = json.loads(raw.decode("utf-8"))
        except (UnicodeError, ValueError, TypeError) as exc:
            raise RuntimeError("provider CAS recovery journal is malformed") from exc
        if not isinstance(state, dict) or state.get("version") not in (1, 2):
            raise RuntimeError("provider CAS recovery journal has an unknown version")
        version = int(state["version"])
        original_exists = bool(state.get("original_exists"))
        original_mode = state.get("original_mode") if version == 2 else None
        replacement_mode = state.get("replacement_mode") if version == 2 else None
        if original_mode is not None and (
            isinstance(original_mode, bool) or not isinstance(original_mode, int) or not 0 <= original_mode <= 0o777
        ):
            raise RuntimeError("provider CAS recovery journal has an invalid original mode")
        if replacement_mode is not None and (
            isinstance(replacement_mode, bool)
            or not isinstance(replacement_mode, int)
            or not 0 <= replacement_mode <= 0o777
        ):
            raise RuntimeError("provider CAS recovery journal has an invalid replacement mode")
        temp_name = str(state.get("temp_name") or "")
        prefix = f".{path.name}.bytemem-"
        if not temp_name.startswith(prefix) or not temp_name.endswith(".tmp"):
            raise RuntimeError("provider CAS recovery journal has an unsafe temp path")
        token = temp_name[len(prefix):-4]
        if len(token) != 32 or any(char not in "0123456789abcdef" for char in token):
            raise RuntimeError("provider CAS recovery journal has an invalid temp identifier")
        temp = path.with_name(temp_name)
        if temp.is_symlink() or (temp.exists() and not temp.is_file()):
            raise RuntimeError("provider CAS recovery temp is unsafe")
        expected = str(state.get("expected") or "")
        replacement = str(state.get("replacement") or "")
        if temp.exists():
            # A recovery temp always contains a complete configuration. Harden
            # it before inspecting or exchanging it, including legacy v1 state.
            _chmod_regular(temp, 0o600)
            if original_exists:
                current_provider = _provider_from_raw(_read_config_bytes(path))
                temp_provider = _provider_from_raw(_read_config_bytes(temp))
                if current_provider == replacement and temp_provider == expected:
                    _rename_exchange(temp, path)
                    _fsync_directory(path.parent)
                    _chmod_regular(temp, 0o600)
                elif not (current_provider == expected and temp_provider == replacement):
                    raise RuntimeError("cannot safely recover interrupted provider CAS")
                if original_mode is not None:
                    _chmod_regular(path, original_mode)
                temp.unlink()
                _fsync_directory(path.parent)
            else:
                temp_info = temp.stat(follow_symlinks=False)
                if path.exists():
                    if not _same_inode(path, temp_info):
                        raise RuntimeError("cannot safely restore an originally missing config")
                    path.unlink()
                    _fsync_directory(path.parent)
                temp.unlink()
                _fsync_directory(path.parent)
        else:
            # Once the temporary old-config inode has been durably removed, the
            # exchange is committed. Finish its mode transition rather than
            # pretending the old bytes can still be restored.
            if path.exists():
                current_provider = _provider_from_raw(_read_config_bytes(path))
                if original_exists and current_provider == expected:
                    if original_mode is not None:
                        _chmod_regular(path, original_mode)
                elif current_provider == replacement:
                    if replacement_mode is not None:
                        _chmod_regular(path, replacement_mode)
                else:
                    raise RuntimeError("cannot safely finalize interrupted provider CAS")
            elif original_exists:
                raise RuntimeError("cannot safely recover a missing original config")
        if not _same_inode(journal, opened):
            raise RuntimeError("provider CAS recovery journal was replaced concurrently")
        journal.unlink()
        _fsync_directory(path.parent)
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _rename_exchange(first: Path, second: Path) -> None:
    renameat2 = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
    if renameat2 is None:
        raise RuntimeError("atomic config exchange is unavailable on this platform")
    renameat2.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    renameat2.restype = ctypes.c_int
    if renameat2(-100, os.fsencode(first), -100, os.fsencode(second), 2) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), str(second))


def compare_and_swap_provider(
    config_path: str | Path,
    *,
    expected: str,
    replacement: str,
    mode: int = 0o600,
    before_write: Callable[[], None] | None = None,
) -> bool:
    path = Path(config_path)
    _validate_parent(path)
    with _cas_operation_lock(path):
        return _compare_and_swap_provider_locked(
            path,
            expected=expected,
            replacement=replacement,
            mode=mode,
            before_write=before_write,
        )


def _compare_and_swap_provider_locked(
    config_path: str | Path,
    *,
    expected: str,
    replacement: str,
    mode: int = 0o600,
    before_write: Callable[[], None] | None = None,
) -> bool:
    """Atomically update only the provider key if the observed config is still current."""
    path = Path(config_path)
    _validate_parent(path)
    _recover_interrupted_cas(path)
    if path.is_symlink():
        raise RuntimeError(f"Hermes config must not be a symlink: {path}")

    if not path.exists():
        if expected:
            return False
        payload = _provider_payload(b"", replacement)
        temp, created = _private_temp(path, payload, mode)
        journal_active = False
        try:
            _write_cas_journal(
                path,
                temp=temp,
                expected=expected,
                replacement=replacement,
                original_exists=False,
                replacement_mode=mode,
            )
            journal_active = True
            if before_write is not None:
                before_write()
            try:
                os.link(temp, path, follow_symlinks=False)
            except FileExistsError:
                temp.unlink()
                _fsync_directory(path.parent)
                _remove_cas_journal(path)
                journal_active = False
                return False
            if not _same_inode(path, created):
                raise RuntimeError("new Hermes config changed during provider CAS")
            _fsync_directory(path.parent)
            temp.unlink()
            _fsync_directory(path.parent)
            _chmod_regular(path, mode)
            _remove_cas_journal(path)
            journal_active = False
            return True
        except BaseException:
            if journal_active:
                try:
                    _recover_interrupted_cas(path)
                except Exception as recovery_error:
                    raise RuntimeError(
                        "provider CAS failed and exact missing-config recovery remains pending"
                    ) from recovery_error
            elif temp.exists():
                temp.unlink()
                _fsync_directory(path.parent)
            raise

    if not path.is_file():
        raise RuntimeError(f"Hermes config must be a regular file: {path}")
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags)
    temp: Path | None = None
    journal_active = False
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        opened = os.fstat(fd)
        original_mode = stat.S_IMODE(opened.st_mode)
        if not _same_inode(path, opened):
            return False
        raw = b""
        while len(raw) <= opened.st_size:
            chunk = os.read(fd, max(1, opened.st_size + 1 - len(raw)))
            if not chunk:
                break
            raw += chunk
        try:
            data = yaml.safe_load(raw.decode("utf-8")) or {}
        except (UnicodeError, yaml.YAMLError, ValueError, TypeError) as exc:
            raise RuntimeError("Hermes config is not readable YAML") from exc
        memory = data.get("memory") if isinstance(data, dict) else {}
        current = str((memory if isinstance(memory, dict) else {}).get("provider") or "")
        if current != expected:
            return False
        payload = _provider_payload(raw, replacement)
        temp, replacement_info = _private_temp(path, payload, mode)
        _write_cas_journal(
            path,
            temp=temp,
            expected=expected,
            replacement=replacement,
            original_exists=True,
            original_mode=original_mode,
            replacement_mode=mode,
        )
        journal_active = True
        # If the original inode becomes the temporary name during exchange it
        # must already be private; recovery restores its live mode from journal.
        os.fchmod(fd, 0o600)
        os.fsync(fd)
        if before_write is not None:
            before_write()
        if not _same_inode(path, opened):
            os.fchmod(fd, original_mode)
            os.fsync(fd)
            temp.unlink()
            _fsync_directory(path.parent)
            temp = None
            _remove_cas_journal(path)
            journal_active = False
            return False

        _rename_exchange(temp, path)
        exchanged_old = temp.stat(follow_symlinks=False)
        if exchanged_old.st_dev != opened.st_dev or exchanged_old.st_ino != opened.st_ino:
            if _same_inode(path, replacement_info):
                _rename_exchange(temp, path)
                _fsync_directory(path.parent)
                _chmod_regular(path, original_mode)
                temp.unlink()
                _fsync_directory(path.parent)
                temp = None
                _remove_cas_journal(path)
                journal_active = False
                return False
            raise RuntimeError("provider CAS exchange produced an unknown original inode")
        if not _same_inode(path, replacement_info):
            raise RuntimeError("Hermes config changed after provider CAS exchange")
        _fsync_directory(path.parent)
        _chmod_regular(temp, 0o600)
        temp.unlink()
        _fsync_directory(path.parent)
        temp = None
        _chmod_regular(path, mode)
        _remove_cas_journal(path)
        journal_active = False
        return True
    except BaseException:
        if journal_active:
            try:
                _recover_interrupted_cas(path)
            except Exception as recovery_error:
                raise RuntimeError(
                    "provider CAS failed and exact existing-config recovery remains pending"
                ) from recovery_error
        elif temp is not None and temp.exists():
            temp.unlink()
            _fsync_directory(path.parent)
        raise
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _write_all(fd: int, payload: bytes) -> None:
    view = memoryview(payload)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise OSError("short write while updating Hermes config")
        view = view[written:]
