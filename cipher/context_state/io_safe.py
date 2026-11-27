"""Concurrency-safe I/O utilities for Muse Cipher.

Provides:
- Persistent sidecar flock locks (`sidecar_lock`, `run_state_lock`) that NEVER unlink lock files.
- Atomic text/JSON writes (`<target>.tmp.<pid>.<tid>` -> flush -> fsync -> chmod -> os.replace) under sidecar lock.
- Locked JSONL append (`append_jsonl_locked`) with flush + fsync.
- SQLite WAL connection (`connect_sqlite_wal`).
- PID + liveness lock ONLY for `cycle.lock` (`acquire_cycle_lock`, `release_cycle_lock`).
"""

from __future__ import annotations

from contextlib import contextmanager
import datetime
import fcntl
import json
import os
from pathlib import Path
import re
import sqlite3
import threading
from typing import Any, Iterator

_RUN_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")

_REGISTRY_GUARD = threading.Lock()
_INPROC_LOCKS: dict[str, dict[str, Any]] = {}


def validate_run_id(run_id: str) -> str:
    """Validate run_id as a safe single path segment."""
    if not run_id or run_id in {".", ".."} or not _RUN_ID_RE.match(run_id):
        raise ValueError(f"Invalid run_id: {run_id!r}")
    return run_id


def _get_lock_entry(lock_key: str) -> dict[str, Any]:
    with _REGISTRY_GUARD:
        entry = _INPROC_LOCKS.get(lock_key)
        if entry is None:
            entry = {
                "rlock": threading.RLock(),
                "count": 0,
                "fd": None,
            }
            _INPROC_LOCKS[lock_key] = entry
        return entry


@contextmanager
def sidecar_lock(target_path: str | Path) -> Iterator[Path]:
    """Acquire an exclusive flock on persistent sidecar `<target>.lock` (or `target` if already `.lock`).

    The sidecar lock file is NEVER unlinked so Linux inode identity stays stable across os.replace().
    Reentrant within the same thread via per-path RLock + refcount so nested calls do not self-deadlock.
    """
    target = Path(target_path)
    lock_path = target if target.name.endswith(".lock") else Path(f"{target}.lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    lock_key = os.path.realpath(str(lock_path))
    entry = _get_lock_entry(lock_key)
    rlock: threading.RLock = entry["rlock"]
    rlock.acquire()
    try:
        if entry["count"] == 0:
            fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
            except BaseException:
                os.close(fd)
                raise
            entry["fd"] = fd
        entry["count"] += 1
        try:
            yield lock_path
        finally:
            entry["count"] -= 1
            if entry["count"] == 0:
                fd = entry["fd"]
                entry["fd"] = None
                if fd is not None:
                    try:
                        fcntl.flock(fd, fcntl.LOCK_UN)
                    finally:
                        os.close(fd)
    finally:
        rlock.release()


@contextmanager
def run_state_lock(state_home: str | Path, run_id: str) -> Iterator[Path]:
    """Acquire the single per-run sidecar lock `$STATE_HOME/runs/<run_id>/run_state.lock`."""
    safe_run_id = validate_run_id(run_id)
    run_dir = Path(state_home) / "runs" / safe_run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(run_dir, 0o700)
    except OSError:
        pass
    lock_path = run_dir / "run_state.lock"
    with sidecar_lock(lock_path) as lp:
        yield lp


def atomic_write_text(
    path: str | Path,
    text: str,
    *,
    mode: int = 0o600,
    lock_path: str | Path | None = None,
) -> Path:
    """Atomically write UTF-8 text via `<target>.tmp.<pid>.<tid>` + fsync + chmod + os.replace."""
    target = Path(path)
    effective_lock = Path(lock_path) if lock_path is not None else Path(f"{target}.lock")
    with sidecar_lock(effective_lock):
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = target.parent / f"{target.name}.tmp.{os.getpid()}.{threading.get_ident()}"
        data = text.encode("utf-8")
        fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
        try:
            view = memoryview(data)
            written = 0
            while written < len(data):
                written += os.write(fd, view[written:])
            os.fsync(fd)
            os.fchmod(fd, mode)
        except BaseException:
            os.close(fd)
            try:
                tmp_path.unlink()
            except OSError:
                pass
            raise
        os.close(fd)
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, target)
    return target


def atomic_write_json(
    path: str | Path,
    obj: Any,
    *,
    mode: int = 0o600,
    lock_path: str | Path | None = None,
    indent: int = 2,
) -> Path:
    """Serialize `obj` as formatted JSON and atomically write to `path`."""
    payload = json.dumps(obj, indent=indent, ensure_ascii=False) + "\n"
    return atomic_write_text(path, payload, mode=mode, lock_path=lock_path)


def append_jsonl_locked(
    path: str | Path,
    record: Any,
    *,
    mode: int = 0o600,
    lock_path: str | Path | None = None,
) -> Path:
    """Append one JSONL record under sidecar lock with flush + fsync."""
    target = Path(path)
    effective_lock = Path(lock_path) if lock_path is not None else Path(f"{target}.lock")
    if isinstance(record, str):
        line = record.rstrip("\r\n") + "\n"
    else:
        line = json.dumps(record, ensure_ascii=False) + "\n"

    with sidecar_lock(effective_lock):
        target.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(target), os.O_WRONLY | os.O_CREAT | os.O_APPEND, mode)
        try:
            with os.fdopen(fd, "a", encoding="utf-8") as fh:
                fh.write(line)
                fh.flush()
                os.fsync(fh.fileno())
        finally:
            try:
                os.chmod(target, mode)
            except OSError:
                pass
    return target


def connect_sqlite_wal(db_path: str | Path) -> sqlite3.Connection:
    """Open SQLite connection configured with WAL mode, busy_timeout=5000, and synchronous=NORMAL."""
    target = Path(db_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(target), timeout=30.0)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA busy_timeout=5000;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    return conn


def _is_pid_alive(pid: int) -> bool:
    """Check whether `pid` is alive using `os.kill(pid, 0)` and `/proc/<pid>/cmdline`."""
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        pass
    except OSError:
        return False

    proc_dir = Path(f"/proc/{pid}")
    if proc_dir.exists():
        stat_path = proc_dir / "stat"
        try:
            stat_text = stat_path.read_text(encoding="utf-8", errors="replace")
            rparen = stat_text.rfind(")")
            if rparen != -1:
                after = stat_text[rparen + 2 :].lstrip()
                if after.startswith("Z"):
                    return False
        except OSError:
            return False

        cmdline_path = proc_dir / "cmdline"
        try:
            cmdline = cmdline_path.read_bytes()
            if not cmdline:
                return False
        except PermissionError:
            return True
        except OSError:
            return False
    return True


def acquire_cycle_lock(lock_path: str | Path) -> bool:
    """Acquire PID-liveness lock ONLY for `cycle.lock`.

    Returns True if acquired, False if held by a live process.
    Reclaims stale locks from dead PIDs or corrupt lock files.
    """
    target = Path(lock_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(
        {
            "pid": os.getpid(),
            "started_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        },
        ensure_ascii=False,
    ) + "\n"

    for _ in range(4):
        try:
            fd = os.open(str(target), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            try:
                raw = target.read_text(encoding="utf-8")
                info = json.loads(raw)
                holder_pid = int(info.get("pid", 0)) if isinstance(info, dict) else 0
            except (OSError, ValueError, TypeError, json.JSONDecodeError):
                holder_pid = 0

            if holder_pid > 0 and _is_pid_alive(holder_pid):
                return False

            try:
                target.unlink()
            except FileNotFoundError:
                pass
            except OSError:
                return False
            continue

        try:
            data = payload.encode("utf-8")
            view = memoryview(data)
            written = 0
            while written < len(data):
                written += os.write(fd, view[written:])
            os.fsync(fd)
        finally:
            os.close(fd)
        return True

    return False


def release_cycle_lock(lock_path: str | Path) -> None:
    """Release `cycle.lock` if owned by the current process."""
    target = Path(lock_path)
    try:
        info = json.loads(target.read_text(encoding="utf-8"))
        holder_pid = int(info.get("pid", 0)) if isinstance(info, dict) else 0
    except FileNotFoundError:
        return
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        return

    if holder_pid == os.getpid():
        try:
            target.unlink()
        except FileNotFoundError:
            pass
