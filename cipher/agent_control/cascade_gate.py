#!/usr/bin/env python3
"""Standalone Cascade Complexity Gate (R0 / R1 / R2) calling scripts/route.py read-only."""

from __future__ import annotations

import argparse
import fnmatch
import json
from pathlib import Path
import subprocess
import sys
from typing import Any

SNAPSHOT_ROOT = next(
    p for p in Path(__file__).resolve().parents
    if (p / "cipher" / "__init__.py").is_file() and (p / "config").is_dir()
)
if str(SNAPSHOT_ROOT) not in sys.path:
    sys.path.insert(0, str(SNAPSHOT_ROOT))

from cipher.verification.diff_guard import load_protected_patterns  # noqa: E402

_R0_MAX_STEPS = 0
_R1_MAX_STEPS = 6
_R2_MAX_STEPS = 20

_INVALID_RC2_STDERR_TOKENS: tuple[str, ...] = (
    "can't open file",
    "traceback",
    "syntaxerror",
    "unrecognized arguments",
    "modulenotfounderror",
    "importerror",
)


def _normalize_target_path(raw_path: str, resolved_root: Path) -> str:
    text = str(raw_path).strip().replace("\\", "/")
    if not text:
        return ""
    p = Path(text)
    if p.is_absolute():
        try:
            text = p.resolve().relative_to(resolved_root.resolve()).as_posix()
        except ValueError:
            text = p.as_posix().lstrip("/")
    while text.startswith("./"):
        text = text[2:]
    return text.lstrip("/")


def _matches_any_pattern(rel: str, patterns: list[str]) -> bool:
    if not rel:
        return False
    for pat in patterns:
        norm_pat = pat.strip()
        if not norm_pat:
            continue
        stripped = norm_pat.rstrip("/")
        if (
            fnmatch.fnmatch(rel, norm_pat)
            or fnmatch.fnmatch(rel, stripped)
            or (norm_pat.endswith("/") and (rel.startswith(norm_pat) or rel == stripped))
        ):
            return True
    return False


def _invoke_route(
    query: str,
    resolved_root: Path,
    timeout: int,
) -> tuple[int, dict[str, Any] | None, bool]:
    """Invoke scripts/route.py --json in isolated mode (-I) with shell=False."""
    route_script = resolved_root / "scripts" / "route.py"
    registry_path = resolved_root / "skills" / "router" / "registry.json"
    if not route_script.is_file():
        return -1, None, True

    cmd = [
        sys.executable,
        "-I",
        str(route_script),
        query,
        "--registry",
        str(registry_path),
        "--json",
    ]
    try:
        proc = subprocess.run(
            cmd,
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError):
        return -1, None, True

    rc = proc.returncode
    stdout_txt = (proc.stdout or "").strip()
    stderr_txt = (proc.stderr or "").lower()

    if rc == 0:
        if not stdout_txt:
            return rc, None, True
        try:
            parsed = json.loads(stdout_txt)
        except json.JSONDecodeError:
            return rc, None, True
        if not isinstance(parsed, dict):
            return rc, None, True
        return rc, parsed, False

    if rc == 2:
        if stdout_txt:
            try:
                parsed = json.loads(stdout_txt)
            except json.JSONDecodeError:
                return rc, None, True
            if not isinstance(parsed, dict):
                return rc, None, True
            return rc, parsed, False
        if any(tok in stderr_txt for tok in _INVALID_RC2_STDERR_TOKENS):
            return rc, None, True
        return (
            rc,
            {
                "query": query,
                "no_match": True,
                "policy_refusal": False,
                "policy_reason": None,
                "band": "HARD",
                "gap": 0.0,
                "results": [],
            },
            False,
        )

    return rc, None, True


def decide_tier(
    query: str,
    *,
    root: Path | None = None,
    target_files: list[str] | None = None,
    diff_lines: int = 0,
    task_type: str = "lookup",
    has_failure_log: bool = False,
    has_l3_doc: bool = True,
    is_audit_or_factual_claim: bool = False,
    r1_failed: bool = False,
    is_deterministic_r0: bool = False,
    timeout: int = 15,
) -> dict[str, Any]:
    """Evaluate Tier 0 (R0), 5 Complexity Gate rules (R2), or 1-Pass Fast (R1)."""
    resolved_root = Path(root).resolve() if root is not None else SNAPSHOT_ROOT
    route_rc, route_result, fail_closed = _invoke_route(query, resolved_root, timeout)

    if fail_closed or route_result is None:
        return {
            "mode": "HALT",
            "tier_recommended": "R2",
            "compute_mode_label": "Compute Mode: R2 (HALT)",
            "fail_closed": True,
            "route_rc": route_rc,
            "route_result": None,
            "reasons": ["route_subprocess_error"],
            "max_steps": 0,
        }

    route_band = "HARD" if route_rc == 2 else str(route_result.get("band", "HARD")).upper()
    norm_files = [
        norm
        for f in (target_files or [])
        if (norm := _normalize_target_path(f, resolved_root))
    ]
    protected_patterns = load_protected_patterns(
        resolved_root / "config" / "protected_paths.txt"
    ) + load_protected_patterns(resolved_root / "config" / "veto_paths.txt")
    touches_protected = any(_matches_any_pattern(rel, protected_patterns) for rel in norm_files)

    task_norm = (task_type or "lookup").strip().lower()
    r0_disqualified = (
        is_audit_or_factual_claim
        or task_norm == "bugfix"
        or has_failure_log
        or len(norm_files) > 1
        or diff_lines > 50
        or task_norm in ("feature", "refactor")
        or touches_protected
        or r1_failed
    )
    if is_deterministic_r0 and not r0_disqualified:
        return {
            "mode": "deterministic_r0",
            "tier_recommended": "R0",
            "compute_mode_label": "Compute Mode: R0 (Deterministic)",
            "fail_closed": False,
            "route_rc": route_rc,
            "route_result": route_result,
            "reasons": ["deterministic_r0"],
            "max_steps": _R0_MAX_STEPS,
        }

    reasons: list[str] = []
    if route_rc == 2 or bool(route_result.get("no_match")):
        reasons.append("route_no_match")

    # 1. Multi-file / large diff / feature / refactor
    if len(norm_files) > 1 or diff_lines > 50 or task_norm in ("feature", "refactor"):
        reasons.append("multi_file_or_large_diff")

    # 2. Bugfix with failure log / stack trace
    if task_norm == "bugfix" and has_failure_log:
        reasons.append("bugfix_with_failure_log")

    # 3. Audit or factual claim without indexed L3 doc
    if is_audit_or_factual_claim and not has_l3_doc:
        reasons.append("audit_without_l3_index")

    # 4. Touches protected_paths or veto_paths
    if touches_protected:
        reasons.append("touches_protected_or_veto_path")

    # 5. R1 escalation or HARD / AMBIGUOUS route band or rc == 2
    if r1_failed or route_band in ("HARD", "AMBIGUOUS") or route_rc == 2:
        reasons.append("r1_escalation_or_hard_route")

    if reasons:
        return {
            "mode": "2-Pass Verified",
            "tier_recommended": "R2",
            "compute_mode_label": "Compute Mode: R2 (2-Pass Verified)",
            "fail_closed": False,
            "route_rc": route_rc,
            "route_result": route_result,
            "reasons": reasons,
            "max_steps": _R2_MAX_STEPS,
        }

    return {
        "mode": "1-Pass Fast",
        "tier_recommended": "R1",
        "compute_mode_label": "Compute Mode: R1 (1-Pass Fast)",
        "fail_closed": False,
        "route_rc": route_rc,
        "route_result": route_result,
        "reasons": ["r1_single_pass_eligible"],
        "max_steps": _R1_MAX_STEPS,
    }


def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="Muse Cipher Cascade Complexity Gate (R0/R1/R2)"
    )
    ap.add_argument("query", help="Task query passed read-only to scripts/route.py")
    ap.add_argument("--files", nargs="*", default=None, help="Target relative file paths")
    ap.add_argument("--diff-lines", type=int, default=0, help="Estimated diff line count")
    ap.add_argument("--task-type", default="lookup", help="Task type (lookup, bugfix, feature, refactor, etc.)")
    ap.add_argument("--has-failure-log", action="store_true", help="Task includes failure log / stack trace")
    ap.add_argument("--no-l3-doc", action="store_true", help="No indexed L3 doc available for audit/claim")
    ap.add_argument("--audit", action="store_true", help="Task is an audit or factual claim")
    ap.add_argument("--r1-failed", action="store_true", help="Previous R1 pass failed and escalates to R2")
    ap.add_argument("--deterministic-r0", action="store_true", help="Task is deterministic R0 eligible")
    ap.add_argument("--root", default=None, help="Override snapshot/repo root directory")
    ap.add_argument("--timeout", type=int, default=15, help="Subprocess timeout in seconds")
    ap.add_argument("--json", action="store_true", help="Print strict JSON decision to stdout")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    decision = decide_tier(
        args.query,
        root=Path(args.root) if args.root else None,
        target_files=args.files,
        diff_lines=args.diff_lines,
        task_type=args.task_type,
        has_failure_log=args.has_failure_log,
        has_l3_doc=not args.no_l3_doc,
        is_audit_or_factual_claim=args.audit,
        r1_failed=args.r1_failed,
        is_deterministic_r0=args.deterministic_r0,
        timeout=args.timeout,
    )
    if args.json:
        print(json.dumps(decision, ensure_ascii=False))
    else:
        print(
            f"{decision['tier_recommended']} | {decision['mode']} | "
            f"reasons={','.join(decision['reasons'])} | route_rc={decision['route_rc']}"
        )
    return 2 if decision["fail_closed"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
