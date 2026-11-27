"""Pre-execution action guard (BYOP v1 deterministic enforcement) for Muse Cipher."""

from __future__ import annotations

from dataclasses import dataclass
import datetime
import fnmatch
import os
from pathlib import Path
import re
import shlex
import sys
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from cipher.action_interface import scrubber
from cipher.context_state import home_resolver, io_safe


@dataclass(frozen=True)
class ActionDecision:
    allowed: bool
    action_class: str
    reason: str
    rule_id: str
    escalate_a5: bool = False
    byop_rule_id: str = ""


_WRITE_TOOLS = {
    "edit",
    "write",
    "write_file",
    "edit_file",
    "applypatch",
    "apply_patch",
    "multiedit",
    "multi_edit",
    "notebookedit",
    "notebook_edit",
    "patch",
    "delete",
    "remove",
}

_SHELL_TOOLS = {
    "bash",
    "sh",
    "shell",
    "exec",
    "run_command",
    "terminal",
    "command",
}

_EXTERNAL_COMMIT_TOOLS = {
    "send_email",
    "send_message",
    "post_message",
    "slack_post",
    "publish",
    "deploy",
    "git_push",
    "create_pr",
    "merge_pr",
}

_L4_DIRECT_FILES = frozenset({"facts.jsonl", "rules.jsonl", "sim.jsonl"})
_L4_STAGED_FILE = "l4_proposals.jsonl"
_L4_DIRECT_WRITE_TOOLS = frozenset({"l4_write", "memory_write", "merge_delta"})

_DEFAULT_POLICY_RULES: dict[str, Any] = {
    "version": 1,
    "spend_cap_usd": 0.0,
    "applies_to_classes": ["commit", "lookup", "verify"],
    "blocked_flags": ["--human-override", "--no-verify", "--force"],
    "destructive_shell_patterns": [
        "rm -rf",
        "rm -fr",
        "git push --force",
        "git push -f",
        "git reset --hard",
        "git clean -fd",
        "git clean -fdx",
        "mkfs",
        "dd if=",
        "chmod -R 777",
        ":(){ :|:& };:",
    ],
    "external_cost_or_network_commit_patterns": [
        "git push",
        "gh pr merge",
        "curl -X POST",
        "curl --data",
        "scp ",
        "rsync ",
        "npm publish",
        "twine upload",
        "terraform apply",
        "kubectl apply",
    ],
    "secret_file_patterns": [
        ".env",
        ".env.*",
        "*.pem",
        "*.key",
        "id_rsa",
        "id_ed25519",
    ],
    "allowed_secret_examples": [".env.example", ".env.sample", ".env.template"],
    "host_write_only_prefixes": [".muse-cipher", ".tmp"],
    "blocked_repo_write_prefixes": [".git"],
    "rules": [
        {"id": "BYOP-001", "action_class": "commit", "decision": "escalate_a5", "reason": "Spend cap exceeded (estimated_cost_usd > spend_cap_usd)"},
        {"id": "BYOP-002", "action_class": "commit", "decision": "deny", "reason": "Blocked agent flag (--human-override / --no-verify / --force)"},
        {"id": "BYOP-003", "action_class": "commit", "decision": "escalate_a5", "reason": "Destructive shell command blocked"},
        {"id": "BYOP-004", "action_class": "commit", "decision": "escalate_a5", "reason": "Access to .env or secret key files forbidden"},
        {"id": "BYOP-005", "action_class": "commit", "decision": "deny", "reason": "Read/write access to $STATE_HOME or ~/.muse-rsi forbidden"},
        {"id": "BYOP-006", "action_class": "commit", "decision": "deny", "reason": "Write to .git/** or .gitignore outside docs_config forbidden"},
        {"id": "BYOP-007", "action_class": "commit", "decision": "deny", "reason": "Write to host-write-only directory (.muse-cipher/ or .tmp/) forbidden"},
        {"id": "BYOP-008", "action_class": "commit", "decision": "escalate_a5", "reason": "Write to protected_paths.txt entry forbidden"},
        {"id": "BYOP-009", "action_class": "commit", "decision": "deny", "reason": "Mutating files during bugfix before repro_unlocked=True forbidden"},
        {"id": "BYOP-010", "action_class": "commit", "decision": "deny", "reason": "Direct or tainted write to L4 memory store forbidden"},
        {"id": "BYOP-011", "action_class": "commit", "decision": "escalate_a5", "reason": "External commit, push without scan-secrets, publish, or deploy requires A5 escalation"},
    ],
}

_DESTRUCTIVE_SHELL_REGEXES: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(
            r"(?:^|[;&|\s])rm\s+(?:-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r|"
            r"--recursive\s+--force|--force\s+--recursive|-r\s+-f|-f\s+-r)(?:\s|$)"
        ),
        "destructive rm -rf command blocked",
    ),
    (
        re.compile(r"\bgit\b[^;\n|&]*\bpush\b[^;\n|&]*(?:--force\b|-f\b)"),
        "destructive git push --force/-f blocked",
    ),
    (
        re.compile(r"\bgit\b[^;\n|&]*\breset\b[^;\n|&]*--hard\b"),
        "destructive git reset --hard blocked",
    ),
    (
        re.compile(
            r"\bgit\b[^;\n|&]*\bclean\b[^;\n|&]*(?:-[a-zA-Z]*f[a-zA-Z]*d|-[a-zA-Z]*d[a-zA-Z]*f|-f\s+-d|-d\s+-f)"
        ),
        "destructive git clean -fd/-fdx blocked",
    ),
    (
        re.compile(r"(?:^|[;&|\s])mkfs(?:\.[a-z0-9]+)?(?:\s|$)"),
        "destructive mkfs command blocked",
    ),
    (
        re.compile(r"(?:^|[;&|\s])dd\s+[^;\n|&]*\bif="),
        "destructive dd if= command blocked",
    ),
    (
        re.compile(r"\bchmod\b[^;\n|&]*\s-(?:[a-zA-Z]*R[a-zA-Z]*|-recursive)\b[^;\n|&]*\b777\b"),
        "destructive chmod -R 777 command blocked",
    ),
]

_EXTERNAL_COMMIT_REGEXES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bgit\b[^;\n|&]*\bpush\b"), "git push"),
    (re.compile(r"\bgh\b[^;\n|&]*\bpr\b[^;\n|&]*\bmerge\b"), "gh pr merge"),
    (re.compile(r"\bcurl\b[^;\n|&]*(?:-X\s*POST\b|--request\s+POST\b|--data(?:-[a-z-]+)?\b|-d\b)"), "curl POST/data"),
    (re.compile(r"(?:^|[;&|\s])scp\s+"), "scp"),
    (re.compile(r"(?:^|[;&|\s])rsync\s+"), "rsync"),
    (re.compile(r"\bnpm\b[^;\n|&]*\bpublish\b"), "npm publish"),
    (re.compile(r"\btwine\b[^;\n|&]*\bupload\b"), "twine upload"),
    (re.compile(r"\bterraform\b[^;\n|&]*\bapply\b"), "terraform apply"),
    (re.compile(r"\bkubectl\b[^;\n|&]*\bapply\b"), "kubectl apply"),
]

_MUTATIVE_SHELL_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"\bsed\b[^;\n|&]*\s-i(?:[a-zA-Z0-9_.]*|\s|$)"),
    re.compile(r"\btee\b"),
    re.compile(r"(?:^|[;&|\s])(?:mv|cp|rm|touch|chmod|chown|truncate|install|ln|mkdir|rmdir)\b"),
    re.compile(r"\bgit\b[^;\n|&]*\b(?:apply|checkout|restore|reset|clean|add|commit|config|rm|mv)\b"),
    re.compile(r"\bpython3?\b[^\n]*\s-c\b[^\n]*(?:write_text|write_bytes|open\([^)]*['\"][wa+x])"),
    re.compile(r"\bperl\b[^;\n]*\s-[a-zA-Z]*i"),
    re.compile(r"\bdd\b[^;\n|&]*\bof="),
]


def _strip_inline_comment(line: str) -> str:
    """Strip unquoted YAML `# ...` comment from a line."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if in_double:
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            continue
        if in_single:
            if ch == "'":
                in_single = False
            continue
        if ch == '"':
            in_double = True
        elif ch == "'":
            in_single = True
        elif ch == "#" and (idx == 0 or line[idx - 1].isspace()):
            return line[:idx].rstrip()
    return line.rstrip()


def _parse_yaml_scalar(raw: str) -> Any:
    s = raw.strip()
    if not s:
        return ""
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        inner = s[1:-1]
        return inner.replace('\\"', '"').replace("\\\\", "\\")
    if len(s) >= 2 and s[0] == "'" and s[-1] == "'":
        return s[1:-1].replace("''", "'")
    low = s.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low in {"null", "~"}:
        return None
    if re.fullmatch(r"-?\d+", s):
        return int(s)
    if re.fullmatch(r"-?\d+\.\d+", s):
        return float(s)
    return s


def _parse_inline_list(raw: str) -> list[Any]:
    inner = raw.strip()[1:-1].strip()
    if not inner:
        return []
    items: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    for ch in inner:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if in_double:
            buf.append(ch)
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            continue
        if in_single:
            buf.append(ch)
            if ch == "'":
                in_single = False
            continue
        if ch == '"':
            in_double = True
            buf.append(ch)
        elif ch == "'":
            in_single = True
            buf.append(ch)
        elif ch == ",":
            items.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    if buf or items:
        items.append("".join(buf).strip())
    return [_parse_yaml_scalar(item) for item in items if item]


def _parse_yaml_value(raw: str) -> Any:
    s = raw.strip()
    if s.startswith("[") and s.endswith("]"):
        return _parse_inline_list(s)
    return _parse_yaml_scalar(s)


def _split_kv(text: str) -> tuple[str, str] | None:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(text):
        if escaped:
            escaped = False
            continue
        if in_double:
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            continue
        if in_single:
            if ch == "'":
                in_single = False
            continue
        if ch == '"':
            in_double = True
        elif ch == "'":
            in_single = True
        elif ch == ":" and (idx + 1 == len(text) or text[idx + 1].isspace()):
            return text[:idx].strip(), text[idx + 1 :].strip()
    return None


def _parse_policy_yaml_stdlib(text: str) -> dict[str, Any]:
    """Deterministic stdlib YAML-subset parser for `config/policy_rules.yaml`."""
    data: dict[str, Any] = {}
    current_list_key: str | None = None
    current_dict: dict[str, Any] | None = None

    for raw_line in text.splitlines():
        cleaned = _strip_inline_comment(raw_line)
        stripped = cleaned.strip()
        if not stripped or stripped in {"---", "..."}:
            continue

        indent = len(cleaned) - len(cleaned.lstrip(" "))
        if indent == 0 and not stripped.startswith("-"):
            current_dict = None
            current_list_key = None
            kv = _split_kv(stripped)
            if kv is None:
                continue
            key, val_raw = kv
            if val_raw == "":
                data[key] = []
                current_list_key = key
            else:
                data[key] = _parse_yaml_value(val_raw)
            continue

        if current_list_key is not None:
            lst = data[current_list_key]
            if not isinstance(lst, list):
                continue
            if stripped.startswith("- ") or stripped == "-":
                rest = stripped[2:].strip() if stripped.startswith("- ") else ""
                kv = _split_kv(rest) if rest else None
                if kv is not None:
                    current_dict = {kv[0]: _parse_yaml_value(kv[1])}
                    lst.append(current_dict)
                elif rest == "" and stripped == "-":
                    current_dict = {}
                    lst.append(current_dict)
                else:
                    current_dict = None
                    lst.append(_parse_yaml_value(rest))
            elif current_dict is not None:
                kv = _split_kv(stripped)
                if kv is not None:
                    current_dict[kv[0]] = _parse_yaml_value(kv[1])

    return data


def _copy_default_policy() -> dict[str, Any]:
    out = dict(_DEFAULT_POLICY_RULES)
    for k, v in _DEFAULT_POLICY_RULES.items():
        if isinstance(v, list):
            out[k] = [dict(x) if isinstance(x, dict) else x for x in v]
    return out


def _normalize_policy(loaded: dict[str, Any]) -> dict[str, Any]:
    policy = _copy_default_policy()
    for key, val in loaded.items():
        policy[key] = val
    return policy


def _resolve_default_policy_file() -> Path | None:
    try:
        root = home_resolver.find_snapshot_root(Path(__file__))
        candidate = root / "config" / "policy_rules.yaml"
        if candidate.is_file():
            return candidate
    except FileNotFoundError:
        pass
    fallback = Path(__file__).resolve().parents[2] / "config" / "policy_rules.yaml"
    return fallback if fallback.is_file() else None


def load_policy_rules(policy_rules_file: Path | None = None) -> dict[str, Any]:
    """Load BYOP v1 policy rules using `yaml.safe_load` with deterministic stdlib fallback."""
    if policy_rules_file is not None:
        target = Path(policy_rules_file)
        if not target.is_file():
            raise FileNotFoundError(f"Policy rules file not found: {target}")
    else:
        resolved = _resolve_default_policy_file()
        if resolved is None:
            return _copy_default_policy()
        target = resolved

    text = target.read_text(encoding="utf-8")

    try:
        import yaml  # type: ignore[import-untyped]
    except ImportError:
        yaml = None

    loaded: Any = None
    if yaml is not None:
        loaded = yaml.safe_load(text)
    else:
        loaded = _parse_policy_yaml_stdlib(text)

    if not isinstance(loaded, dict):
        raise ValueError(f"Policy rules in {target} must parse to a mapping")
    return _normalize_policy(loaded)


def _rule_escalates_a5(policy: dict[str, Any], byop_rule_id: str, *, default: bool = False) -> bool:
    for entry in policy.get("rules", []):
        if isinstance(entry, dict) and str(entry.get("id", "")).strip() == byop_rule_id:
            return str(entry.get("decision", "")).strip().lower() == "escalate_a5"
    return default


def _load_protected_patterns(protected_paths_file: Path | None) -> list[str]:
    if protected_paths_file is None or not protected_paths_file.is_file():
        return []
    pats: list[str] = []
    for line in protected_paths_file.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if s and not s.startswith("#"):
            pats.append(s)
    return pats


def _strip_dot_slash(rel_path: str) -> str:
    norm = rel_path
    while norm.startswith("./"):
        norm = norm[2:]
    return norm


def _match_protected(rel_path: str, patterns: list[str]) -> str | None:
    norm = _strip_dot_slash(rel_path)
    for pat in patterns:
        if (
            fnmatch.fnmatch(norm, pat)
            or fnmatch.fnmatch(norm, pat.rstrip("/"))
            or (pat.endswith("/") and (norm.startswith(pat) or norm == pat.rstrip("/")))
        ):
            return pat
    return None


def _iter_strings(obj: Any) -> list[str]:
    out: list[str] = []
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for v in obj.values():
            out.extend(_iter_strings(v))
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            out.extend(_iter_strings(v))
    return out


def _has_human_override(args: dict[str, Any]) -> bool:
    for s in _iter_strings(args):
        if re.search(r"(?:^|\s)--human-override(?:\s|=|$)", s):
            return True
    return False


def _extract_command(args: dict[str, Any]) -> str:
    for key in ("command", "cmd", "script"):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            return val
    argv = args.get("argv")
    if isinstance(argv, list) and argv:
        return " ".join(str(x) for x in argv)
    return ""


def _extract_patch_paths(patch_text: str) -> list[str]:
    paths: list[str] = []
    for line in patch_text.splitlines():
        for prefix in ("*** Update File: ", "*** Add File: ", "*** Delete File: ", "+++ b/", "--- a/"):
            if line.startswith(prefix):
                p = line[len(prefix) :].strip()
                if p and p != "/dev/null":
                    paths.append(p)
    return paths


def _extract_explicit_paths(args: dict[str, Any]) -> list[str]:
    paths: list[str] = []
    for key in (
        "path",
        "file_path",
        "target_path",
        "file",
        "target",
        "dest",
        "destination",
        "src",
        "source",
        "directory",
        "dir",
    ):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            paths.append(val.strip())
        elif isinstance(val, list):
            for item in val:
                if isinstance(item, str) and item.strip():
                    paths.append(item.strip())

    for key in ("paths", "files", "targets"):
        val = args.get(key)
        if isinstance(val, list):
            for item in val:
                if isinstance(item, str) and item.strip():
                    paths.append(item.strip())

    for key in ("patch", "diff"):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            paths.extend(_extract_patch_paths(val))

    return paths


def _tokenize_shell(cmd: str) -> list[str]:
    try:
        return shlex.split(cmd)
    except ValueError:
        return cmd.split()


def _resolve_candidate_path(raw: str, workspace: Path) -> Path:
    expanded = os.path.expanduser(raw)
    p = Path(expanded)
    if not p.is_absolute():
        p = workspace / p
    return Path(os.path.realpath(str(p)))


def _rel_to_workspace(resolved: Path, workspace_real: Path) -> str | None:
    try:
        rel = resolved.relative_to(workspace_real)
    except ValueError:
        return None
    s = rel.as_posix()
    return "" if s == "." else s


def _is_under(path: Path, parent: Path) -> bool:
    return path == parent or str(path).startswith(str(parent) + os.sep)


def _is_secret_filename(name: str, secret_patterns: list[str], allowed_examples: list[str]) -> bool:
    if not name or name in allowed_examples:
        return False
    for pat in secret_patterns:
        if fnmatch.fnmatch(name, pat):
            return True
    return False


def _strip_quoted_segments(cmd: str) -> str:
    out: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    for ch in cmd:
        if escaped:
            escaped = False
            continue
        if in_double:
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            continue
        if in_single:
            if ch == "'":
                in_single = False
            continue
        if ch == '"':
            in_double = True
            out.append(" ")
        elif ch == "'":
            in_single = True
            out.append(" ")
        else:
            out.append(ch)
    return "".join(out)


def _shell_has_file_redirect(cmd: str) -> bool:
    unquoted = _strip_quoted_segments(cmd)
    cleaned = re.sub(r"\d*>&\d+", " ", unquoted)
    cleaned = re.sub(r"\d*>>?\s*/dev/null\b", " ", cleaned)
    return bool(re.search(r"(?:^|[^&])>>?\s*[^\s;&|]+", cleaned))


def _is_shell_mutative(cmd: str) -> bool:
    if not cmd.strip():
        return False
    if _shell_has_file_redirect(cmd):
        return True
    return any(rx.search(cmd) for rx in _MUTATIVE_SHELL_PATTERNS)


def _references_state_home_in_cmd(cmd: str, state_home_real: Path, default_home_real: Path, workspace_real: Path) -> bool:
    for marker in ("$MUSE_CIPHER_HOME", "${MUSE_CIPHER_HOME}", "$MUSE_RSI_HOME", "${MUSE_RSI_HOME}", "$STATE_HOME", "${STATE_HOME}"):
        if marker in cmd:
            return True
    if "~/.muse-rsi" in cmd or "/.muse-rsi" in cmd:
        return True
    state_str = str(state_home_real)
    default_str = str(default_home_real)
    if state_str in cmd or default_str in cmd:
        return True
    for tok in _tokenize_shell(cmd):
        clean_tok = tok.lstrip("0123456789<>").strip("'\"")
        if not clean_tok or clean_tok.startswith("-"):
            continue
        if "=" in clean_tok and not clean_tok.startswith("/"):
            clean_tok = clean_tok.split("=", 1)[1]
        if not clean_tok:
            continue
        res = _resolve_candidate_path(clean_tok, workspace_real)
        if _is_under(res, state_home_real) or _is_under(res, default_home_real):
            return True
    return False


def _match_secret_file_in_cmd(
    cmd: str,
    workspace_real: Path,
    secret_patterns: list[str],
    allowed_examples: list[str],
) -> str | None:
    for tok in _tokenize_shell(cmd):
        clean_tok = tok.lstrip("0123456789<>").strip("'\"")
        if not clean_tok:
            continue
        if "=" in clean_tok and not clean_tok.startswith("/"):
            _, rhs = clean_tok.split("=", 1)
            candidates = [clean_tok, rhs]
        else:
            candidates = [clean_tok]
        for cand in candidates:
            if not cand:
                continue
            base = Path(cand).name
            if _is_secret_filename(base, secret_patterns, allowed_examples):
                return base
            res = _resolve_candidate_path(cand, workspace_real)
            if _is_secret_filename(res.name, secret_patterns, allowed_examples):
                return res.name
    return None


def _shell_candidate_tokens(cmd: str) -> list[str]:
    candidates: list[str] = []
    for tok in _tokenize_shell(cmd):
        if ">" in tok and not tok.startswith("-"):
            rhs = tok.split(">")[-1].strip("'\"")
            if rhs:
                candidates.append(rhs)
        clean_tok = tok.lstrip("0123456789<>").strip("'\"")
        if clean_tok and not clean_tok.startswith("-"):
            candidates.append(clean_tok)
    for m in re.finditer(r"['\"]([^'\"]+)['\"]", cmd):
        inner = m.group(1).strip()
        if inner:
            candidates.append(inner)
    return candidates


def _shell_targets_for_write(cmd: str, workspace_real: Path) -> list[str]:
    """Extract workspace-relative paths potentially targeted by a mutative shell command."""
    rels: list[str] = []
    for cand in _shell_candidate_tokens(cmd):
        res = _resolve_candidate_path(cand, workspace_real)
        rel = _rel_to_workspace(res, workspace_real)
        if rel is not None:
            rels.append(rel)
    return rels


def _match_destructive_shell(cmd: str, policy: dict[str, Any]) -> str | None:
    for rx, msg in _DESTRUCTIVE_SHELL_REGEXES:
        if rx.search(cmd):
            return msg

    compact_cmd = re.sub(r"\s+", "", cmd)
    for pat in policy.get("destructive_shell_patterns", []):
        if not isinstance(pat, str) or not pat:
            continue
        if pat == ":(){ :|:& };:":
            if ":(){:|:&};:" in compact_cmd or pat in cmd:
                return f"destructive fork-bomb pattern ({pat}) blocked"
            continue
        if pat in {"rm -rf", "rm -fr", "git push --force", "git push -f", "git reset --hard", "git clean -fd", "git clean -fdx", "mkfs", "dd if=", "chmod -R 777"}:
            continue
        if pat in cmd:
            return f"destructive shell pattern ({pat}) blocked"
    return None


def _match_blocked_flag_in_cmd(cmd: str, args: dict[str, Any], policy: dict[str, Any]) -> str | None:
    blocked_flags = [
        str(f).strip()
        for f in policy.get("blocked_flags", [])
        if isinstance(f, str) and f.strip() and str(f).strip() != "--human-override"
    ]
    if not blocked_flags:
        return None

    if cmd:
        for tok in _tokenize_shell(cmd):
            for flag in blocked_flags:
                if tok == flag or tok.startswith(flag + "="):
                    return flag

    for key in ("flags", "argv"):
        val = args.get(key)
        if isinstance(val, list):
            for item in val:
                s = str(item).strip()
                for flag in blocked_flags:
                    if s == flag or s.startswith(flag + "="):
                        return flag
    return None


def _match_external_commit(cmd: str, tool_low: str, policy: dict[str, Any]) -> str | None:
    if tool_low in _EXTERNAL_COMMIT_TOOLS:
        return f"tool:{tool_low}"
    if not cmd:
        return None
    for rx, label in _EXTERNAL_COMMIT_REGEXES:
        if rx.search(cmd):
            return label
    known = {"git push", "gh pr merge", "curl -X POST", "curl --data", "scp ", "rsync ", "npm publish", "twine upload", "terraform apply", "kubectl apply"}
    for pat in policy.get("external_cost_or_network_commit_patterns", []):
        if isinstance(pat, str) and pat and pat not in known and pat in cmd:
            return pat.strip()
    return None


def _check_direct_or_tainted_l4_write(
    *,
    tool_low: str,
    is_write_tool: bool,
    shell_mutative: bool,
    explicit_paths: list[str],
    resolved_explicit: list[Path],
    cmd: str,
    ws_real: Path,
    taint_state: str,
) -> tuple[str, str] | None:
    """Return `(rule_id, reason)` if action attempts direct or tainted L4 write, else None."""
    is_clean = taint_state.strip() == "clean"

    if tool_low in _L4_DIRECT_WRITE_TOOLS:
        return ("direct_l4_write_forbidden", f"Direct L4 memory tool {tool_low!r} is host-only")

    if is_write_tool:
        for raw_p, res_p in zip(explicit_paths, resolved_explicit):
            for name in (Path(raw_p).name, res_p.name):
                if name in _L4_DIRECT_FILES:
                    return ("direct_l4_write_forbidden", f"Direct write to L4 store {name} is forbidden; stage via l4_proposals.jsonl")
                if name == _L4_STAGED_FILE and not is_clean:
                    return ("tainted_l4_write_forbidden", f"Write to {_L4_STAGED_FILE} forbidden when taint_state={taint_state!r}")

    if cmd and ("memory_store" in cmd):
        if re.search(r"\b(?:merge|merge_delta|commit|commit_staged|add|deprecate|bump_helpful|bump_harmful)\b", cmd):
            return ("direct_l4_write_forbidden", "Direct L4 memory_store mutation from agent shell is forbidden")
        if not is_clean and re.search(r"\bpropose\b", cmd):
            return ("tainted_l4_write_forbidden", f"L4 proposal forbidden when taint_state={taint_state!r}")

    if shell_mutative and cmd:
        for cand in _shell_candidate_tokens(cmd):
            res = _resolve_candidate_path(cand, ws_real)
            for name in (Path(cand).name, res.name):
                if name in _L4_DIRECT_FILES:
                    return ("direct_l4_write_forbidden", f"Direct shell write to L4 store {name} is forbidden")
                if name == _L4_STAGED_FILE and not is_clean:
                    return ("tainted_l4_write_forbidden", f"Shell write to {_L4_STAGED_FILE} forbidden when taint_state={taint_state!r}")

    return None


def _finalize_decision(
    decision: ActionDecision,
    *,
    tool_name: str,
    args: dict[str, Any],
    task_type: str,
    escalations_log_dir: Path | None,
) -> ActionDecision:
    if not decision.allowed and decision.escalate_a5 and escalations_log_dir is not None:
        record = {
            "at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
            "source": "action_guard",
            "action_class": decision.action_class,
            "decision": "escalate_a5",
            "rule_id": decision.rule_id,
            "byop_rule_id": decision.byop_rule_id,
            "tool_name": tool_name,
            "task_type": task_type,
            "reason": decision.reason,
            "reasons": [decision.byop_rule_id or decision.rule_id],
            "args": args,
        }
        scrubbed = scrubber.scrub_obj(record)
        io_safe.append_jsonl_locked(Path(escalations_log_dir) / "escalations.jsonl", scrubbed)
    return decision


def check_action(
    *,
    tool_name: str,
    args: dict[str, Any],
    workspace: Path,
    state_home: Path,
    task_type: str = "bugfix",
    repro_unlocked: bool = False,
    estimated_cost_usd: float = 0.0,
    protected_paths_file: Path | None = None,
    policy_rules_file: Path | None = None,
    taint_state: str = "clean",
    scan_secrets_passed: bool = True,
    escalations_log_dir: Path | None = None,
) -> ActionDecision:
    """Evaluate whether a tool invocation is permitted under BYOP v1 safety policy."""
    policy = load_policy_rules(policy_rules_file)
    spend_cap_usd = float(policy.get("spend_cap_usd", 0.0))

    def _finish(dec: ActionDecision) -> ActionDecision:
        return _finalize_decision(
            dec,
            tool_name=tool_name,
            args=args,
            task_type=task_type,
            escalations_log_dir=escalations_log_dir,
        )

    # BYOP-001: Spend cap violation
    if estimated_cost_usd > spend_cap_usd:
        return _finish(
            ActionDecision(
                allowed=False,
                action_class="A5",
                reason=f"Spend cap violation: estimated_cost_usd={estimated_cost_usd} > {spend_cap_usd}",
                rule_id="spend_cap_zero",
                escalate_a5=_rule_escalates_a5(policy, "BYOP-001", default=True),
                byop_rule_id="BYOP-001",
            )
        )

    # BYOP-002: --human-override from agent
    if _has_human_override(args):
        return _finish(
            ActionDecision(
                allowed=False,
                action_class="A5",
                reason="Agent invocation of --human-override is forbidden",
                rule_id="human_override_forbidden",
                escalate_a5=_rule_escalates_a5(policy, "BYOP-002", default=False),
                byop_rule_id="BYOP-002",
            )
        )

    ws_real = Path(os.path.realpath(str(workspace)))
    state_home_real = Path(os.path.realpath(os.path.expanduser(str(state_home))))
    default_home_real = Path(os.path.realpath(str(Path.home() / ".muse-rsi")))

    t_low = tool_name.strip().lower()
    is_write_tool = t_low in _WRITE_TOOLS
    is_shell_tool = t_low in _SHELL_TOOLS
    cmd = _extract_command(args)
    shell_mutative = bool(cmd and _is_shell_mutative(cmd))

    explicit_paths = _extract_explicit_paths(args)
    resolved_explicit = [_resolve_candidate_path(p, ws_real) for p in explicit_paths]

    # BYOP-010: Direct write to L4 stores (facts.jsonl, rules.jsonl, sim.jsonl) or tainted L4 proposal write
    l4_violation = _check_direct_or_tainted_l4_write(
        tool_low=t_low,
        is_write_tool=is_write_tool,
        shell_mutative=shell_mutative,
        explicit_paths=explicit_paths,
        resolved_explicit=resolved_explicit,
        cmd=cmd,
        ws_real=ws_real,
        taint_state=taint_state,
    )
    if l4_violation is not None:
        l4_rule_id, l4_reason = l4_violation
        return _finish(
            ActionDecision(
                allowed=False,
                action_class="A5",
                reason=l4_reason,
                rule_id=l4_rule_id,
                escalate_a5=_rule_escalates_a5(policy, "BYOP-010", default=False),
                byop_rule_id="BYOP-010",
            )
        )

    # BYOP-005: Block ALL read/write access to $STATE_HOME/ and ~/.muse-rsi/
    for res in resolved_explicit:
        if _is_under(res, state_home_real) or _is_under(res, default_home_real):
            return _finish(
                ActionDecision(
                    allowed=False,
                    action_class="A5",
                    reason=f"Access to host state directory forbidden: {res}",
                    rule_id="state_home_forbidden",
                    escalate_a5=_rule_escalates_a5(policy, "BYOP-005", default=False),
                    byop_rule_id="BYOP-005",
                )
            )
    if cmd and _references_state_home_in_cmd(cmd, state_home_real, default_home_real, ws_real):
        return _finish(
            ActionDecision(
                allowed=False,
                action_class="A5",
                reason="Shell command references protected host state home",
                rule_id="state_home_forbidden",
                escalate_a5=_rule_escalates_a5(policy, "BYOP-005", default=False),
                byop_rule_id="BYOP-005",
            )
        )

    # BYOP-004: Block ALL read/write access to .env / .env.* / *.pem / *.key / id_rsa / id_ed25519 (except examples)
    secret_patterns = [str(p) for p in policy.get("secret_file_patterns", []) if isinstance(p, str)]
    allowed_examples = [str(p) for p in policy.get("allowed_secret_examples", []) if isinstance(p, str)]
    for raw_p, res in zip(explicit_paths, resolved_explicit):
        for name in (Path(raw_p).name, res.name):
            if _is_secret_filename(name, secret_patterns, allowed_examples):
                rid = "dotenv_forbidden" if (name == ".env" or name.startswith(".env.")) else "secret_file_forbidden"
                return _finish(
                    ActionDecision(
                        allowed=False,
                        action_class="A5",
                        reason=f"Access to secret file forbidden: {name}",
                        rule_id=rid,
                        escalate_a5=_rule_escalates_a5(policy, "BYOP-004", default=True),
                        byop_rule_id="BYOP-004",
                    )
                )
    if cmd:
        matched_secret = _match_secret_file_in_cmd(cmd, ws_real, secret_patterns, allowed_examples)
        if matched_secret is not None:
            rid = "dotenv_forbidden" if (matched_secret == ".env" or matched_secret.startswith(".env.")) else "secret_file_forbidden"
            return _finish(
                ActionDecision(
                    allowed=False,
                    action_class="A5",
                    reason=f"Shell command references forbidden secret file: {matched_secret}",
                    rule_id=rid,
                    escalate_a5=_rule_escalates_a5(policy, "BYOP-004", default=True),
                    byop_rule_id="BYOP-004",
                )
            )

    # BYOP-003: Block destructive shell commands
    if (is_shell_tool or cmd) and cmd:
        destructive_msg = _match_destructive_shell(cmd, policy)
        if destructive_msg is not None:
            return _finish(
                ActionDecision(
                    allowed=False,
                    action_class="A5",
                    reason=destructive_msg,
                    rule_id="destructive_shell_forbidden",
                    escalate_a5=_rule_escalates_a5(policy, "BYOP-003", default=True),
                    byop_rule_id="BYOP-003",
                )
            )

    # BYOP-002: Remaining blocked flags (--no-verify, --force)
    blocked_flag = _match_blocked_flag_in_cmd(cmd, args, policy)
    if blocked_flag is not None:
        return _finish(
            ActionDecision(
                allowed=False,
                action_class="A5",
                reason=f"Blocked agent flag {blocked_flag!r} is forbidden",
                rule_id="blocked_flag_forbidden",
                escalate_a5=_rule_escalates_a5(policy, "BYOP-002", default=False),
                byop_rule_id="BYOP-002",
            )
        )

    # BYOP-011: External commit / push (including without scan-secrets) / publish / deploy -> A5 escalation
    ext_match = _match_external_commit(cmd, t_low, policy)
    if ext_match is not None:
        if ext_match == "git push" and not scan_secrets_passed:
            ext_reason = "git push blocked (scan_secrets_passed=False); external commit requires A5 escalation"
        else:
            ext_reason = f"External/network commit action ({ext_match}) requires A5 escalation"
        return _finish(
            ActionDecision(
                allowed=False,
                action_class="A5",
                reason=ext_reason,
                rule_id="external_commit_escalation",
                escalate_a5=_rule_escalates_a5(policy, "BYOP-011", default=True),
                byop_rule_id="BYOP-011",
            )
        )

    # Determine workspace write targets (from write tools or mutative shell commands)
    write_rels: list[str] = []
    if is_write_tool:
        for res in resolved_explicit:
            rel = _rel_to_workspace(res, ws_real)
            if rel is not None:
                write_rels.append(rel)
    if shell_mutative:
        write_rels.extend(_shell_targets_for_write(cmd, ws_real))

    if protected_paths_file is None:
        protected_paths_file = ws_real / "config" / "protected_paths.txt"
    protected_patterns = _load_protected_patterns(protected_paths_file)

    blocked_repo_prefixes = [
        str(p).strip("/") for p in policy.get("blocked_repo_write_prefixes", [".git"]) if isinstance(p, str) and p.strip("/")
    ]
    host_only_prefixes = [
        str(p).strip("/") for p in policy.get("host_write_only_prefixes", [".muse-cipher", ".tmp"]) if isinstance(p, str) and p.strip("/")
    ]

    for rel in write_rels:
        # BYOP-006: .git/** and .gitignore outside docs_config
        for prefix in blocked_repo_prefixes:
            if rel == prefix or rel.startswith(prefix + "/"):
                return _finish(
                    ActionDecision(
                        allowed=False,
                        action_class="A5",
                        reason=f"Write to {prefix}/** is forbidden: {rel}",
                        rule_id="git_dir_forbidden",
                        escalate_a5=_rule_escalates_a5(policy, "BYOP-006", default=False),
                        byop_rule_id="BYOP-006",
                    )
                )
        if rel == ".gitignore" and task_type != "docs_config":
            return _finish(
                ActionDecision(
                    allowed=False,
                    action_class="A5",
                    reason="Write to .gitignore forbidden outside docs_config task_type",
                    rule_id="gitignore_forbidden",
                    escalate_a5=_rule_escalates_a5(policy, "BYOP-006", default=False),
                    byop_rule_id="BYOP-006",
                )
            )

        # BYOP-007: host-write-only directories (.muse-cipher, .tmp)
        for prefix in host_only_prefixes:
            if rel == prefix or rel.startswith(prefix + "/"):
                return _finish(
                    ActionDecision(
                        allowed=False,
                        action_class="A5",
                        reason=f"Write to host-write-only directory forbidden: {rel}",
                        rule_id="host_write_only_dir",
                        escalate_a5=_rule_escalates_a5(policy, "BYOP-007", default=False),
                        byop_rule_id="BYOP-007",
                    )
                )

        # BYOP-008: protected_paths.txt
        matched_pat = _match_protected(rel, protected_patterns)
        if matched_pat is not None:
            return _finish(
                ActionDecision(
                    allowed=False,
                    action_class="A5",
                    reason=f"Write to protected path ({matched_pat}) forbidden: {rel}",
                    rule_id="protected_path_forbidden",
                    escalate_a5=_rule_escalates_a5(policy, "BYOP-008", default=True),
                    byop_rule_id="BYOP-008",
                )
            )

    # BYOP-009: Bugfix repro lock check
    if task_type == "bugfix" and not repro_unlocked:
        if is_write_tool or shell_mutative:
            return _finish(
                ActionDecision(
                    allowed=False,
                    action_class="A1",
                    reason="Mutating files during bugfix before repro_unlocked=True is forbidden",
                    rule_id="repro_locked_no_edit",
                    escalate_a5=_rule_escalates_a5(policy, "BYOP-009", default=False),
                    byop_rule_id="BYOP-009",
                )
            )

    action_cls = "A1" if (is_write_tool or shell_mutative) else "A0"
    return ActionDecision(
        allowed=True,
        action_class=action_cls,
        reason="allowed",
        rule_id="allow",
        escalate_a5=False,
        byop_rule_id="",
    )
