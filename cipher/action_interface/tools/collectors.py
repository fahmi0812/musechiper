"""Zero-cost deterministic local collectors (`rg_search` and `read_file_lines`)."""

from __future__ import annotations

import fnmatch
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
from typing import Any

_SKIP_DIRS = {".git", "__pycache__", ".tmp", ".muse-cipher", "node_modules"}


def rg_search(
    pattern: str,
    workspace: str | Path,
    *,
    glob: str | None = None,
    max_matches: int = 50,
) -> list[dict[str, Any]]:
    """Search `workspace` with `rg` (shell=False) if available, falling back to pure-Python regex."""
    if not isinstance(pattern, str) or not pattern:
        raise ValueError("pattern must be a non-empty string")
    if max_matches < 0:
        raise ValueError("max_matches must be >= 0")

    try:
        compiled = re.compile(pattern)
    except re.error as exc:
        raise ValueError(f"Invalid regex pattern {pattern!r}: {exc}") from exc

    ws = Path(workspace)
    if not ws.is_dir():
        raise FileNotFoundError(f"Workspace directory not found: {ws}")

    if max_matches == 0:
        return []

    rg_bin = shutil.which("rg")
    if rg_bin:
        cmd = [
            rg_bin,
            "--line-number",
            "--no-heading",
            "--color",
            "never",
        ]
        if glob:
            cmd.extend(["-g", glob])
        cmd.extend(["--", pattern, "."])

        proc = subprocess.run(
            cmd,
            cwd=str(ws),
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        if proc.returncode in (0, 1):
            matches: list[dict[str, Any]] = []
            for raw_line in proc.stdout.splitlines():
                parts = raw_line.split(":", 2)
                if len(parts) != 3:
                    continue
                rel_p, line_no_s, text = parts
                if rel_p.startswith("./"):
                    rel_p = rel_p[2:]
                try:
                    line_no = int(line_no_s)
                except ValueError:
                    continue
                matches.append(
                    {
                        "path": rel_p,
                        "line": line_no,
                        "text": text,
                    }
                )
                if len(matches) >= max_matches:
                    break
            return matches

    matches = []
    for root, dirs, files in os.walk(ws, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
        for fname in sorted(files):
            fpath = Path(root) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            rel = fpath.relative_to(ws).as_posix()
            if glob and not (fnmatch.fnmatch(rel, glob) or fnmatch.fnmatch(fname, glob)):
                continue

            try:
                head = fpath.read_bytes()[:4096]
            except OSError:
                continue
            if b"\x00" in head:
                continue

            try:
                with fpath.open("r", encoding="utf-8", errors="replace") as fh:
                    for lineno, line in enumerate(fh, start=1):
                        clean_line = line.rstrip("\r\n")
                        if compiled.search(clean_line):
                            matches.append(
                                {
                                    "path": rel,
                                    "line": lineno,
                                    "text": clean_line,
                                }
                            )
                            if len(matches) >= max_matches:
                                return matches
            except OSError:
                continue

    return matches


def read_file_lines(path: str | Path, start: int = 1, end: int = 100) -> str:
    """Read 1-indexed inclusive line slice `[start, end]` from regular file `path`."""
    if start < 1:
        raise ValueError(f"start must be >= 1, got {start}")
    if end < start:
        raise ValueError(f"end ({end}) must be >= start ({start})")

    target = Path(path)
    st = target.stat()
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"Refusing non-regular file: {target}")

    selected: list[str] = []
    with target.open("r", encoding="utf-8", errors="replace") as fh:
        for lineno, line in enumerate(fh, start=1):
            if lineno < start:
                continue
            if lineno > end:
                break
            selected.append(line.rstrip("\r\n"))

    return "\n".join(selected)
