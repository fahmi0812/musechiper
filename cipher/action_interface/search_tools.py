"""On-demand progressive disclosure search over local tools, L3 index, and skill registry."""

from __future__ import annotations

import json
from pathlib import Path
import re
import stat
from typing import Any

from cipher.action_interface.tools import TOOL_CATALOG
from cipher.action_interface.tools.collectors import read_file_lines, rg_search
from cipher.context_state.home_resolver import find_snapshot_root

_VALID_DETAILS = {"name", "summary", "full"}
_TOKEN_RE = re.compile(r"[a-z0-9_./-]+")
_PATH_HINT_RE = re.compile(r"([A-Za-z0-9_./-]+\.(?:py|md|json|yaml|yml|sh|txt))")


def _one_line(text: str, max_len: int = 200) -> str:
    collapsed = " ".join(str(text or "").split())
    if len(collapsed) <= max_len:
        return collapsed
    return collapsed[: max_len - 3].rstrip() + "..."


def _resolve_registry_path(workspace: Path | None) -> Path | None:
    if workspace is not None:
        ws_reg = Path(workspace) / "skills" / "router" / "registry.json"
        if ws_reg.is_file():
            return ws_reg
    try:
        root = find_snapshot_root(Path(__file__))
        cand = root / "skills" / "router" / "registry.json"
        if cand.is_file():
            return cand
    except FileNotFoundError:
        pass
    fallback = Path(__file__).resolve().parents[2] / "skills" / "router" / "registry.json"
    return fallback if fallback.is_file() else None


def _load_registry_entries(workspace: Path | None) -> list[dict[str, Any]]:
    reg_path = _resolve_registry_path(workspace)
    if reg_path is None:
        return []
    try:
        data = json.loads(reg_path.read_text(encoding="utf-8"))
    except (OSError, ValueError, json.JSONDecodeError):
        return []

    skills = data.get("skills", []) if isinstance(data, dict) else []
    if not isinstance(skills, list):
        return []

    entries: list[dict[str, Any]] = []
    for item in skills:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name", "")).strip()
        if not name:
            continue
        notes = str(item.get("notes", "") or "").strip()
        domain = str(item.get("domain", "") or "").strip()
        tier = str(item.get("tier", "") or "").strip()
        summary_raw = notes if notes else f"{domain} ({tier})".strip()
        keywords = item.get("keywords", [])
        if not isinstance(keywords, list):
            keywords = []
        entries.append(
            {
                "name": name,
                "source": "skill_registry",
                "summary": _one_line(summary_raw),
                "path": str(item.get("path") or "skills/router/registry.json"),
                "url": str(item.get("url", "") or ""),
                "repo": str(item.get("repo", "") or ""),
                "domain": domain,
                "tier": tier,
                "type": str(item.get("type", "") or ""),
                "keywords": [str(k) for k in keywords],
                "schema": {
                    "type": item.get("type", ""),
                    "domain": domain,
                    "tier": tier,
                    "repo": item.get("repo", ""),
                    "url": item.get("url", ""),
                },
            }
        )
    return entries


def _clean_md_token(text: str) -> str:
    s = text.strip()
    if (s.startswith("`") and s.endswith("`")) or (s.startswith("**") and s.endswith("**")):
        return s.strip("`*").strip()
    return s.strip("`* ").strip()


def _load_l3_index_entries(workspace: Path | None) -> list[dict[str, Any]]:
    if workspace is None:
        return []
    index_path = Path(workspace) / ".muse-cipher" / "INDEX.md"
    if not index_path.is_file():
        return []
    try:
        lines = index_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []

    entries: list[dict[str, Any]] = []
    current_section = ""

    for lineno, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue

        if stripped.startswith("#"):
            current_section = stripped.lstrip("#").strip()
            continue

        # Markdown table row
        if stripped.startswith("|") and stripped.endswith("|"):
            cells = [_clean_md_token(c) for c in stripped.strip("|").split("|")]
            if not cells or all(set(c) <= {"-", ":"} or not c for c in cells):
                continue
            if cells[0].lower() in {"name", "module", "file", "symbol", "component"}:
                continue
            name = cells[0]
            rest = " — ".join(c for c in cells[1:] if c)
            if not name:
                continue
            m_path = _PATH_HINT_RE.search(stripped)
            ref_path = m_path.group(1) if m_path else ".muse-cipher/INDEX.md"
            entries.append(
                {
                    "name": name,
                    "source": "l3_index",
                    "summary": _one_line(rest or current_section or name),
                    "path": ref_path,
                    "keywords": [current_section] if current_section else [],
                    "schema": {
                        "index_file": ".muse-cipher/INDEX.md",
                        "line": lineno,
                        "section": current_section,
                        "raw": stripped,
                    },
                }
            )
            continue

        # Markdown bullet or numbered list item
        bullet_match = re.match(r"^(?:[-*]|\d+\.)\s+(.+)$", stripped)
        if bullet_match:
            body = bullet_match.group(1).strip()
            name = ""
            summary = body

            # Match `name`: desc  or **name** — desc  or name: desc
            lead_match = re.match(
                r"^(?:`([^`]+)`|\*\*([^*]+)\*\*|([^:—–\-\s][^:—–]*?))\s*(?::|—|–|\s-\s)\s*(.+)$",
                body,
            )
            if lead_match:
                name = (lead_match.group(1) or lead_match.group(2) or lead_match.group(3) or "").strip()
                summary = lead_match.group(4).strip()
            else:
                code_or_bold = re.match(r"^(?:`([^`]+)`|\*\*([^*]+)\*\*)", body)
                if code_or_bold:
                    name = (code_or_bold.group(1) or code_or_bold.group(2) or "").strip()
                else:
                    name = _one_line(body, max_len=60)

            if not name:
                continue

            m_path = _PATH_HINT_RE.search(body)
            ref_path = m_path.group(1) if m_path else ".muse-cipher/INDEX.md"
            entries.append(
                {
                    "name": name,
                    "source": "l3_index",
                    "summary": _one_line(summary),
                    "path": ref_path,
                    "keywords": [current_section] if current_section else [],
                    "schema": {
                        "index_file": ".muse-cipher/INDEX.md",
                        "line": lineno,
                        "section": current_section,
                        "raw": body,
                    },
                }
            )

    return entries


def _load_local_tool_entries() -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    for tool in TOOL_CATALOG:
        entries.append(
            {
                "name": str(tool["name"]),
                "source": "local_tool",
                "summary": _one_line(str(tool.get("summary", ""))),
                "path": str(tool.get("path", "cipher/action_interface/tools/")),
                "keywords": list(tool.get("keywords", [])),
                "schema": dict(tool.get("schema", {})),
            }
        )
    return entries


def _score_entry(entry: dict[str, Any], q_lower: str, tokens: list[str]) -> float:
    if not q_lower:
        return 1.0

    name_l = entry["name"].lower()
    summary_l = entry.get("summary", "").lower()
    path_l = entry.get("path", "").lower()
    domain_l = entry.get("domain", "").lower()
    keywords_l = " ".join(str(k).lower() for k in entry.get("keywords", []))

    score = 0.0
    if name_l == q_lower:
        score += 100.0
    elif q_lower in name_l:
        score += 50.0

    if q_lower in summary_l:
        score += 20.0
    if q_lower in keywords_l:
        score += 25.0
    if q_lower in path_l:
        score += 15.0

    for tok in tokens:
        if len(tok) < 2 and len(tokens) > 1:
            continue
        if tok == name_l:
            score += 40.0
        elif tok in name_l:
            score += 18.0
        if tok in keywords_l:
            score += 12.0
        if tok in path_l:
            score += 8.0
        if tok in domain_l:
            score += 6.0
        if tok in summary_l:
            score += 5.0

    return score


def _format_entry(entry: dict[str, Any], score: float, detail: str) -> dict[str, Any]:
    if detail == "name":
        return {
            "name": entry["name"],
            "source": entry["source"],
            "score": score,
        }
    if detail == "summary":
        return {
            "name": entry["name"],
            "source": entry["source"],
            "score": score,
            "summary": entry["summary"],
        }
    # detail == "full"
    out: dict[str, Any] = {
        "name": entry["name"],
        "source": entry["source"],
        "score": score,
        "summary": entry["summary"],
        "path": entry.get("path", ""),
        "schema": entry.get("schema", {}),
        "keywords": entry.get("keywords", []),
    }
    for extra_key in ("domain", "tier", "type", "repo", "url"):
        if entry.get(extra_key):
            out[extra_key] = entry[extra_key]
    return out


def search_tools(
    query: str,
    *,
    detail: str = "summary",
    workspace: str | Path | None = None,
    limit: int = 10,
) -> list[dict[str, Any]]:
    """On-demand search over local tools, `.muse-cipher/INDEX.md`, and `skills/router/registry.json`."""
    if detail not in _VALID_DETAILS:
        raise ValueError(f"Invalid detail={detail!r}; expected one of {sorted(_VALID_DETAILS)}")
    if limit <= 0:
        return []

    ws_path = Path(workspace) if workspace is not None else None
    candidates: list[dict[str, Any]] = []
    candidates.extend(_load_local_tool_entries())
    candidates.extend(_load_l3_index_entries(ws_path))
    candidates.extend(_load_registry_entries(ws_path))

    q_lower = str(query or "").strip().lower()
    tokens = _TOKEN_RE.findall(q_lower) if q_lower else []

    source_priority = {"local_tool": 0, "l3_index": 1, "skill_registry": 2}
    scored: list[tuple[float, int, str, dict[str, Any]]] = []

    for entry in candidates:
        score = _score_entry(entry, q_lower, tokens)
        if q_lower and score <= 0.0:
            continue
        scored.append(
            (
                -score,
                source_priority.get(entry["source"], 9),
                entry["name"].lower(),
                _format_entry(entry, score, detail),
            )
        )

    scored.sort(key=lambda tup: (tup[0], tup[1], tup[2]))
    return [item[3] for item in scored[:limit]]


def _confine_workspace_path(path: str | Path, workspace: str | Path) -> Path:
    """Resolve `path` strictly within `workspace.resolve()`, rejecting traversal and symlinks."""
    raw_str = str(path)
    if not raw_str or "\x00" in raw_str:
        raise ValueError(f"Invalid path in workspace lookup: {path!r}")

    ws_resolved = Path(workspace).resolve()
    raw_p = Path(raw_str)

    if raw_p.is_absolute():
        # Allow an absolute path ONLY if every component inside workspace has no symlink escape
        try:
            rel_p = raw_p.relative_to(ws_resolved)
        except ValueError as exc:
            raise ValueError(f"Path escape outside workspace rejected: {path!r}") from exc
    else:
        if ".." in raw_p.parts:
            raise ValueError(f"Path escape outside workspace rejected: {path!r}")
        rel_p = raw_p

    cur = ws_resolved
    for part in rel_p.parts:
        if part in ("", "."):
            continue
        cur = cur / part
        if cur.is_symlink():
            raise ValueError(f"Symlink escape outside workspace rejected: {path!r}")

    resolved = cur.resolve()
    if not resolved.is_relative_to(ws_resolved):
        raise ValueError(f"Path escape outside workspace rejected: {path!r}")
    if not resolved.exists():
        raise FileNotFoundError(f"File not found inside workspace: {path!r}")
    st = resolved.lstat()
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"Refusing non-regular file: {path!r}")
    return resolved


def read_file_slice(
    path: str | Path,
    start_line: int,
    end_line: int,
    *,
    max_chars: int = 4000,
    workspace: str | Path | None = None,
) -> str:
    """Read a bounded 1-indexed inclusive line slice `[start_line, end_line]` for L3 lookup."""
    target = _confine_workspace_path(path, workspace) if workspace is not None else Path(path)
    text = read_file_lines(target, start=start_line, end=end_line)
    if max_chars <= 0:
        return ""
    if len(text) <= max_chars:
        return text
    marker = "\n[...truncated]"
    if len(marker) < max_chars:
        return text[: max_chars - len(marker)] + marker
    return text[:max_chars]


def search_and_slice(
    pattern: str,
    workspace: Path,
    *,
    glob: str | None = None,
    context_lines: int = 3,
    max_matches: int = 10,
    max_chars: int = 4000,
) -> list[dict[str, Any]]:
    """Search `workspace` with `rg_search` and read bounded, confined line slices around each match."""
    if isinstance(context_lines, bool) or not isinstance(context_lines, int) or context_lines < 0:
        raise ValueError(f"context_lines must be a non-negative integer, got {context_lines!r}")
    if isinstance(max_matches, bool) or not isinstance(max_matches, int) or max_matches < 0:
        raise ValueError(f"max_matches must be a non-negative integer, got {max_matches!r}")
    if isinstance(max_chars, bool) or not isinstance(max_chars, int) or max_chars < 0:
        raise ValueError(f"max_chars must be a non-negative integer, got {max_chars!r}")

    if glob is not None:
        if not isinstance(glob, str) or "\x00" in glob or glob.startswith(("/", "\\")) or ".." in Path(glob).parts:
            raise ValueError(f"Unsafe glob pattern rejected: {glob!r}")

    ws = Path(workspace)
    if not ws.is_dir():
        raise FileNotFoundError(f"Workspace directory not found: {ws}")
    ws_resolved = ws.resolve()

    matches = rg_search(pattern, ws_resolved, glob=glob, max_matches=max_matches)
    if not matches:
        return []

    results: list[dict[str, Any]] = []
    remaining_chars = max_chars

    for match in matches:
        raw_rel = match.get("path", "")
        target = _confine_workspace_path(raw_rel, ws_resolved)
        if remaining_chars <= 0:
            break

        line_no = int(match["line"])
        start_line = max(1, line_no - context_lines)
        req_end_line = max(start_line, line_no + context_lines)

        snippet = read_file_slice(
            target,
            start_line,
            req_end_line,
            max_chars=remaining_chars,
        )
        remaining_chars -= len(snippet)

        rel_posix = target.relative_to(ws_resolved).as_posix()
        line_count = len(snippet.splitlines()) if snippet else 0
        actual_end_line = start_line + line_count - 1 if line_count > 0 else start_line

        results.append(
            {
                "path": rel_posix,
                "line": line_no,
                "start_line": start_line,
                "end_line": actual_end_line,
                "match_text": str(match.get("text", "")),
                "slice": snippet,
            }
        )

    return results
