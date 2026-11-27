"""Host-mediated confined readers (`read_run_log` and `read_artifact`).

Enforces 5 mandatory canonical path confinement controls under `run_state_lock`:
1. Plain basename only (rejects empty, `/`, `\\`, `..`, `\\x00`, leading `.`) + explicit
   lookup order (`tainted/` first, then `clean/`, or explicit `bucket in ("clean", "tainted")`).
2. Strict `os.path.realpath()` containment inside the official workspace subdir.
3. Anti-symlink & anti-FIFO-DoS (`dir_fd` via `O_RDONLY | O_DIRECTORY | O_NOFOLLOW`,
   file via `O_RDONLY | O_NOFOLLOW | O_NONBLOCK`, `stat.S_ISREG(os.fstat(fd).st_mode)`).
4. Sticky taint propagation (`raise_taint()`) BEFORE returning any text bytes if located in
   `tainted/`, marked `tainted_external` in `run_logs_manifest.json`, or tagged in header/frontmatter.
5. Re-scrubbing via `scrubber.scrub_text()` before returning to the caller.
"""

from __future__ import annotations

import errno
import json
import os
from pathlib import Path
import re
import stat
from typing import Any, Mapping

from cipher.action_interface import scrubber
from cipher.context_state.home_resolver import (
    TAINT_EXTERNAL,
    raise_taint,
    read_taint,
)
from cipher.context_state.io_safe import run_state_lock, validate_run_id

_TAINT_HEADER_RE = re.compile(
    r"(?im)^(?:#\s*)?taint_state\s*:\s*[\"']?tainted_external[\"']?\s*$"
)


def _validate_basename(basename: str) -> str:
    if not isinstance(basename, str) or not basename:
        raise ValueError("basename must be a non-empty string")
    if (
        "\x00" in basename
        or "/" in basename
        or "\\" in basename
        or ".." in basename
        or basename.startswith(".")
    ):
        raise ValueError(f"Unsafe basename rejected: {basename!r}")
    return basename


def _validate_bucket(bucket: str | None) -> tuple[str, ...]:
    if bucket is None:
        return ("tainted", "clean")
    if bucket not in ("clean", "tainted"):
        raise ValueError(f"Invalid bucket {bucket!r}; expected 'clean' or 'tainted'")
    return (bucket,)


def _check_no_symlink_components(ws: Path, rel_parts: tuple[str, ...]) -> None:
    cur = ws
    for part in rel_parts:
        cur = cur / part
        if cur.is_symlink():
            raise ValueError(f"Refusing symlink directory component: {cur}")


def _manifest_marks_tainted(state_home: Path, safe_run_id: str, basename: str) -> bool:
    manifest_path = state_home / "runs" / safe_run_id / "run_logs_manifest.json"
    if not manifest_path.is_file():
        return False
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError, json.JSONDecodeError):
        return False
    if not isinstance(manifest, dict):
        return False

    for list_key in ("logs", "entries"):
        items = manifest.get(list_key)
        if not isinstance(items, list):
            continue
        for entry in items:
            if not isinstance(entry, dict):
                continue
            entry_bname = str(entry.get("basename", ""))
            rel_path = str(entry.get("rel_path", ""))
            log_path = str(entry.get("log_path", ""))
            matches = (
                entry_bname == basename
                or rel_path.endswith(f"/{basename}")
                or log_path.endswith(f"/{basename}")
            )
            if matches and (
                str(entry.get("taint_state", "")).strip() == TAINT_EXTERNAL
                or str(entry.get("bucket", "")).strip() == "tainted"
            ):
                return True
    return False


def _header_marks_tainted(raw_text: str) -> bool:
    head = "\n".join(raw_text.splitlines()[:30])
    return bool(_TAINT_HEADER_RE.search(head))


def _read_confined_file(
    *,
    kind: str,
    rel_base_parts: tuple[str, ...],
    basename: str,
    workspace: str | Path,
    state_home: str | Path,
    run_id: str,
    bucket: str | None = None,
    max_chars: int = 4000,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    safe_basename = _validate_basename(basename)
    buckets_to_try = _validate_bucket(bucket)
    safe_run_id = validate_run_id(run_id)
    ws = Path(workspace)
    home = Path(state_home)

    ws_real = os.path.realpath(str(ws))

    with run_state_lock(home, safe_run_id):
        found_bucket: str | None = None
        raw_text: str = ""

        for cand_bucket in buckets_to_try:
            rel_parts = (*rel_base_parts, cand_bucket)
            _check_no_symlink_components(ws, rel_parts)

            official_subdir = ws.joinpath(*rel_parts)
            official_subdir_real = os.path.realpath(str(official_subdir))
            expected_subdir_real = os.path.join(ws_real, *rel_parts)
            if (
                os.path.commonpath([ws_real, official_subdir_real]) != ws_real
                or official_subdir_real != expected_subdir_real
            ):
                raise ValueError(f"Path confinement violation on directory: {official_subdir}")

            try:
                dir_fd = os.open(
                    official_subdir_real,
                    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                )
            except FileNotFoundError:
                continue
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise ValueError(f"Refusing invalid directory: {official_subdir}") from exc
                raise

            try:
                target_real = os.path.realpath(os.path.join(official_subdir_real, safe_basename))
                if (
                    os.path.commonpath([official_subdir_real, target_real]) != official_subdir_real
                    or os.path.dirname(target_real) != official_subdir_real
                    or target_real == official_subdir_real
                ):
                    raise ValueError(f"Path confinement violation on target: {safe_basename!r}")

                try:
                    fd = os.open(
                        safe_basename,
                        os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                        dir_fd=dir_fd,
                    )
                except FileNotFoundError:
                    continue
                except OSError as exc:
                    if exc.errno in (errno.ELOOP, errno.ENXIO):
                        raise ValueError(f"Refusing unsafe file {safe_basename!r}: {exc}") from exc
                    raise

                try:
                    st = os.fstat(fd)
                    if not stat.S_ISREG(st.st_mode):
                        raise ValueError(
                            f"Refusing non-regular file (FIFO/dir/device): {safe_basename!r}"
                        )
                    chunks: list[bytes] = []
                    while True:
                        chunk = os.read(fd, 65536)
                        if not chunk:
                            break
                        chunks.append(chunk)
                    raw_text = b"".join(chunks).decode("utf-8", errors="replace")
                    found_bucket = cand_bucket
                    break
                finally:
                    os.close(fd)
            finally:
                os.close(dir_fd)

        if found_bucket is None:
            raise FileNotFoundError(
                f"{kind} {safe_basename!r} not found in buckets {buckets_to_try}"
            )

        tainted = (
            found_bucket == "tainted"
            or (kind == "run_log" and _manifest_marks_tainted(home, safe_run_id, safe_basename))
            or _header_marks_tainted(raw_text)
        )

        if tainted:
            raise_taint(
                home,
                safe_run_id,
                workspace=ws,
                reason=f"host_read:{kind}",
                source=safe_basename,
            )
            current_taint = TAINT_EXTERNAL
            effective_bucket = "tainted"
        else:
            current_taint = read_taint(home, safe_run_id)
            effective_bucket = found_bucket

    scrubbed = scrubber.scrub_text(raw_text, env=env)
    total_chars = len(scrubbed)

    if max_chars <= 0:
        content = ""
        truncated = total_chars > 0
    elif total_chars > max_chars:
        marker = f"\n[...truncated {total_chars} chars]"
        if len(marker) < max_chars:
            content = scrubbed[: max_chars - len(marker)] + marker
        else:
            content = scrubbed[:max_chars]
        truncated = True
    else:
        content = scrubbed
        truncated = False

    return {
        "basename": safe_basename,
        "bucket": effective_bucket,
        "taint_state": current_taint,
        "content": content,
        "truncated": truncated,
        "total_chars": total_chars,
    }


def read_run_log(
    basename: str,
    *,
    workspace: str | Path,
    state_home: str | Path,
    run_id: str,
    bucket: str | None = None,
    max_chars: int = 4000,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Read a run log under `<workspace>/.tmp/run_logs/{tainted,clean}/` with full confinement."""
    return _read_confined_file(
        kind="run_log",
        rel_base_parts=(".tmp", "run_logs"),
        basename=basename,
        workspace=workspace,
        state_home=state_home,
        run_id=run_id,
        bucket=bucket,
        max_chars=max_chars,
        env=env,
    )


def read_artifact(
    basename: str,
    *,
    workspace: str | Path,
    state_home: str | Path,
    run_id: str,
    bucket: str | None = None,
    max_chars: int = 4000,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Read an artifact under `<workspace>/.muse-cipher/artifacts/{tainted,clean}/` with full confinement."""
    return _read_confined_file(
        kind="artifact",
        rel_base_parts=(".muse-cipher", "artifacts"),
        basename=basename,
        workspace=workspace,
        state_home=state_home,
        run_id=run_id,
        bucket=bucket,
        max_chars=max_chars,
        env=env,
    )
