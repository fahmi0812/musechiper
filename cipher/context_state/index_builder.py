"""Lightweight L3 Knowledge Tree index builder (`<workspace>/.muse-cipher/INDEX.md`).

Scans static documentation/specification files (`*.md`, `*.yaml`, `*.yml`, `*.txt`)
at workspace root and selected `doc_dirs`, scrubs secrets/PII via `scrubber.scrub_text()`,
renders a concise Markdown index readable by `search_tools.py`, writes atomically
(`mode=0o600`), and refreshes `diff_guard` baseline when `state_home` & `run_id` are given.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
from pathlib import Path
import re
import sys
from typing import Any, Mapping

from cipher.action_interface import scrubber
from cipher.context_state.io_safe import (
    atomic_write_text,
    run_state_lock,
    validate_run_id,
)
from cipher.verification import diff_guard

DEFAULT_DOC_DIRS: tuple[str, ...] = ("docs", "setup", "config", "evals", "skills")
DOC_EXTENSIONS: frozenset[str] = frozenset({".md", ".yaml", ".yml", ".txt"})
INDEX_REL_PATH = Path(".muse-cipher") / "INDEX.md"

_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".tmp",
        ".muse-cipher",
        "__pycache__",
        "node_modules",
        ".venv",
        "venv",
        "run_logs",
        "transcripts",
        "ledger",
        "sessions",
        "chat_logs",
    }
)

_CONVERSATION_FILE_RE = re.compile(
    r"^(?:transcripts?-\d{4}-\d{2}|chat_log.*|conversation.*)\.(?:md|txt|ya?ml)$",
    re.IGNORECASE,
)
_ATX_H1_RE = re.compile(r"^#\s+(.+?)\s*#*$")
_ATX_ANY_HEADING_RE = re.compile(r"^#{1,6}\s+(.+?)\s*#*$")
_HR_RE = re.compile(r"^(?:[-*_]\s*){3,}$")
_TABLE_SEP_RE = re.compile(r"^\|[\s:|-]+\|$")
_YAML_DIVIDER_RE = re.compile(r"^(?:#\s*[-=_*]{3,}|---\s*|\.\.\.\s*)$")


def _utc_now_iso() -> str:
    return (
        datetime.datetime.now(datetime.timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


def _one_line(text: str, max_len: int) -> str:
    collapsed = " ".join(str(text or "").split())
    if max_len <= 0:
        return ""
    if len(collapsed) <= max_len:
        return collapsed
    if max_len <= 3:
        return collapsed[:max_len]
    return collapsed[: max_len - 3].rstrip() + "..."


def _clean_summary_line(raw: str) -> str:
    s = raw.strip()
    if s.startswith(">"):
        s = s.lstrip(">").strip()
    s = re.sub(r"^(?:[-*+]|\d+\.)\s+", "", s)
    if s.startswith("|") and s.endswith("|"):
        cells = [c.strip(" `*") for c in s.strip("|").split("|") if c.strip()]
        s = " | ".join(cells)
    return s.strip()


def _extract_markdown_meta(text: str, fallback_name: str) -> tuple[str, str]:
    lines = text.splitlines()
    body_start = 0
    fm_name = ""
    fm_title = ""
    fm_desc = ""

    if lines and lines[0].strip() == "---":
        limit = min(len(lines), 60)
        for idx in range(1, limit):
            st = lines[idx].strip()
            if st in {"---", "..."}:
                body_start = idx + 1
                break
            if ":" in st and not st.startswith("#"):
                k, v = st.split(":", 1)
                key = k.strip().lower()
                val = v.strip().strip("\"'")
                if key == "name" and val:
                    fm_name = val
                elif key == "title" and val:
                    fm_title = val
                elif key == "description" and val:
                    fm_desc = val

    h1_title = ""
    h1_idx = -1
    any_heading = ""
    any_heading_idx = -1
    in_fence = False

    for idx in range(body_start, len(lines)):
        st = lines[idx].strip()
        if st.startswith("```") or st.startswith("~~~"):
            in_fence = not in_fence
            continue
        if in_fence or not st:
            continue
        m1 = _ATX_H1_RE.match(st)
        if m1 and not h1_title:
            h1_title = m1.group(1).strip()
            h1_idx = idx
            break
        m_any = _ATX_ANY_HEADING_RE.match(st)
        if m_any and not any_heading:
            any_heading = m_any.group(1).strip()
            any_heading_idx = idx

    if h1_title:
        title = h1_title
        heading_idx = h1_idx
    elif any_heading:
        title = any_heading
        heading_idx = any_heading_idx
    else:
        title = fm_title or fm_name or fallback_name
        heading_idx = -1

    def _find_first_body_line(start_at: int, stop_at: int | None = None) -> str:
        end_at = len(lines) if stop_at is None else stop_at
        fence = False
        for idx in range(start_at, end_at):
            st = lines[idx].strip()
            if st.startswith("```") or st.startswith("~~~"):
                fence = not fence
                continue
            if fence or not st:
                continue
            if st.startswith("#") or _HR_RE.match(st) or _TABLE_SEP_RE.match(st):
                continue
            if st.startswith("<!--") and st.endswith("-->"):
                continue
            cleaned = _clean_summary_line(st)
            if cleaned:
                return cleaned
        return ""

    summary = ""
    if heading_idx >= 0:
        summary = _find_first_body_line(heading_idx + 1)
        if not summary and heading_idx > body_start:
            summary = _find_first_body_line(body_start, heading_idx)
    else:
        summary = _find_first_body_line(body_start)

    if not summary:
        summary = fm_desc or title

    return title, summary


def _extract_yaml_or_text_meta(text: str, fallback_name: str) -> tuple[str, str]:
    lines = text.splitlines()
    title = ""
    summary = ""
    first_non_comment = ""

    for raw in lines:
        st = raw.strip()
        if not st or _YAML_DIVIDER_RE.match(st):
            continue
        if st.startswith("#"):
            cleaned = st.lstrip("#").strip()
            if not cleaned or _YAML_DIVIDER_RE.match(cleaned):
                continue
            if not title:
                title = cleaned
            elif not summary and cleaned != title:
                summary = cleaned
                break
        else:
            if not first_non_comment:
                first_non_comment = st
            if not title:
                title = st
            elif not summary and st != title:
                summary = st
                break

    if not title:
        title = fallback_name
    if not summary:
        summary = first_non_comment if first_non_comment and first_non_comment != title else title

    return title, summary


def _extract_file_entry(
    fpath: Path,
    rel_path: str,
    group: str,
    *,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any] | None:
    try:
        raw_bytes = fpath.read_bytes()
    except OSError:
        return None
    if b"\x00" in raw_bytes[:4096]:
        return None

    raw_text = raw_bytes.decode("utf-8", errors="replace")
    line_count = len(raw_text.splitlines())

    if fpath.suffix.lower() == ".md":
        raw_title, raw_summary = _extract_markdown_meta(raw_text, fpath.name)
    else:
        raw_title, raw_summary = _extract_yaml_or_text_meta(raw_text, fpath.name)

    scrubbed_title = scrubber.scrub_text(raw_title, env=env)
    scrubbed_summary = scrubber.scrub_text(raw_summary, env=env)

    clean_title = _one_line(scrubbed_title, max_len=100) or fpath.name
    clean_summary = _one_line(scrubbed_summary, max_len=160) or clean_title

    return {
        "path": rel_path,
        "group": group,
        "title": clean_title,
        "lines": line_count,
        "summary": clean_summary,
    }


def _validate_doc_dir(doc_dir: str) -> str:
    raw = str(doc_dir or "").strip()
    if not raw or "\x00" in raw:
        raise ValueError(f"Invalid doc_dir: {doc_dir!r}")
    p = Path(raw)
    if p.is_absolute() or ".." in p.parts:
        raise ValueError(f"Unsafe doc_dir outside workspace: {doc_dir!r}")
    norm = p.as_posix().strip("/")
    if not norm or norm == ".":
        raise ValueError(f"Invalid doc_dir: {doc_dir!r}")
    return norm


def _collect_doc_files(
    ws: Path,
    *,
    doc_dirs: tuple[str, ...],
    max_files: int,
) -> list[tuple[str, Path, str]]:
    if not isinstance(max_files, int) or isinstance(max_files, bool) or max_files < 0:
        raise ValueError(f"max_files must be a non-negative integer, got {max_files!r}")

    if max_files == 0:
        return []

    ws_resolved = ws.resolve()
    collected: list[tuple[str, Path, str]] = []
    seen_rel: set[str] = set()

    # 1. Root static docs
    for entry in sorted(ws.iterdir(), key=lambda p: p.name):
        if len(collected) >= max_files:
            return collected
        if entry.is_symlink() or not entry.is_file():
            continue
        if entry.suffix.lower() not in DOC_EXTENSIONS:
            continue
        if _CONVERSATION_FILE_RE.match(entry.name):
            continue
        try:
            if not entry.resolve().is_relative_to(ws_resolved):
                continue
        except OSError:
            continue
        rel = entry.name
        if rel not in seen_rel:
            seen_rel.add(rel)
            collected.append((rel, entry, "root"))

    # 2. Selected doc_dirs
    for raw_dir in doc_dirs:
        if len(collected) >= max_files:
            break
        group = _validate_doc_dir(raw_dir)
        base_dir = ws / group
        if base_dir.is_symlink() or not base_dir.is_dir():
            continue
        try:
            if not base_dir.resolve().is_relative_to(ws_resolved):
                continue
        except OSError:
            continue

        for root, dirs, files in os.walk(base_dir, followlinks=False):
            root_p = Path(root)
            dirs[:] = sorted(
                d
                for d in dirs
                if d not in _SKIP_DIRS and not (root_p / d).is_symlink()
            )
            for fname in sorted(files):
                if len(collected) >= max_files:
                    return collected
                fpath = root_p / fname
                if fpath.is_symlink() or not fpath.is_file():
                    continue
                if fpath.suffix.lower() not in DOC_EXTENSIONS:
                    continue
                if _CONVERSATION_FILE_RE.match(fname):
                    continue
                try:
                    if not fpath.resolve().is_relative_to(ws_resolved):
                        continue
                except OSError:
                    continue
                rel = fpath.relative_to(ws).as_posix()
                if rel not in seen_rel:
                    seen_rel.add(rel)
                    collected.append((rel, fpath, group))

    return collected


def _render_index_markdown(
    entries: list[dict[str, Any]],
    *,
    generated_at: str,
    workspace_root: str,
) -> str:
    lines: list[str] = [
        "# L3 Knowledge Index",
        "",
        f"> generated_at: {generated_at}",
        f"> workspace_root: {workspace_root}",
        f"> files_indexed: {len(entries)}",
        "",
    ]

    if not entries:
        lines.append("(No static documentation files indexed.)")
        lines.append("")
        return "\n".join(lines)

    grouped: dict[str, list[dict[str, Any]]] = {}
    for entry in entries:
        grouped.setdefault(entry["group"], []).append(entry)

    for group, group_entries in grouped.items():
        lines.append(f"## {group}")
        for item in group_entries:
            lines.append(
                f"- `{item['path']}` — {item['title']} ({item['lines']} lines): {item['summary']}"
            )
        lines.append("")

    return "\n".join(lines)


def build_l3_index(
    workspace: str | Path,
    *,
    state_home: str | Path | None = None,
    run_id: str | None = None,
    doc_dirs: tuple[str, ...] = DEFAULT_DOC_DIRS,
    max_files: int = 200,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Scan static docs in `workspace` and write `<workspace>/.muse-cipher/INDEX.md` atomically."""
    ws = Path(workspace)
    if not ws.is_dir():
        raise FileNotFoundError(f"Workspace directory not found: {ws}")

    mc_dir = ws / ".muse-cipher"
    if mc_dir.is_symlink():
        raise ValueError(f"Refusing symlinked .muse-cipher directory: {mc_dir}")
    index_path = ws / INDEX_REL_PATH
    if index_path.is_symlink():
        raise ValueError(f"Refusing symlinked L3 index file: {index_path}")

    doc_files = _collect_doc_files(ws, doc_dirs=doc_dirs, max_files=max_files)
    entries: list[dict[str, Any]] = []
    for rel_path, fpath, group in doc_files:
        item = _extract_file_entry(fpath, rel_path, group, env=env)
        if item is not None:
            entries.append(item)

    generated_at = _utc_now_iso()
    ws_label = _one_line(scrubber.scrub_text(str(ws.resolve()), env=env), max_len=400)
    markdown_text = _render_index_markdown(
        entries,
        generated_at=generated_at,
        workspace_root=ws_label,
    )

    group_counts: dict[str, int] = {}
    for item in entries:
        g = item["group"]
        group_counts[g] = group_counts.get(g, 0) + 1

    baseline_refreshed = False

    if state_home is not None and run_id is not None:
        home = Path(state_home)
        safe_run_id = validate_run_id(run_id)
        with run_state_lock(home, safe_run_id) as lock_path:
            mc_dir.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(mc_dir, 0o700)
            except OSError:
                pass
            atomic_write_text(index_path, markdown_text, mode=0o600, lock_path=lock_path)

            bpath = home / "runs" / safe_run_id / "diff_baseline.json"
            if bpath.is_file() or (ws / ".git").exists():
                diff_guard.refresh_diff_baseline(ws, home, safe_run_id, hold_lock=False)
                baseline_refreshed = True
    else:
        mc_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(mc_dir, 0o700)
        except OSError:
            pass
        atomic_write_text(index_path, markdown_text, mode=0o600)

    return {
        "index_path": str(index_path),
        "rel_path": INDEX_REL_PATH.as_posix(),
        "workspace_root": ws_label,
        "generated_at": generated_at,
        "files_indexed": len(entries),
        "groups": group_counts,
        "entries": entries,
        "baseline_refreshed": baseline_refreshed,
    }


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="Build lightweight L3 Knowledge Index at <workspace>/.muse-cipher/INDEX.md."
    )
    ap.add_argument(
        "--workspace",
        required=True,
        help="Target workspace directory.",
    )
    ap.add_argument(
        "--state-home",
        default=None,
        help="Optional STATE_HOME for run_state_lock + diff_baseline refresh.",
    )
    ap.add_argument(
        "--run-id",
        default=None,
        help="Optional run_id (used with --state-home).",
    )
    ap.add_argument(
        "--max-files",
        type=int,
        default=200,
        help="Maximum static documentation files to index (default: 200).",
    )
    return ap.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    result = build_l3_index(
        args.workspace,
        state_home=args.state_home,
        run_id=args.run_id,
        max_files=args.max_files,
    )
    summary = {
        "index_path": result["index_path"],
        "rel_path": result["rel_path"],
        "files_indexed": result["files_indexed"],
        "groups": result["groups"],
        "baseline_refreshed": result["baseline_refreshed"],
        "generated_at": result["generated_at"],
    }
    print(json.dumps(summary, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
