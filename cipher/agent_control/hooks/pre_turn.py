#!/usr/bin/env python3
"""Pre-turn lifecycle hook: unified STOP check, taint reconcile, L1 taint check, baseline & CoT clear."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
from typing import Any, Mapping

SNAPSHOT_ROOT = next(
    p for p in Path(__file__).resolve().parents
    if (p / "cipher" / "__init__.py").is_file() and (p / "config").is_dir()
)
sys.path = [str(SNAPSHOT_ROOT)] + [p for p in sys.path if p and p != str(SNAPSHOT_ROOT)]

from cipher.agent_control import cascade_gate  # noqa: E402
from cipher.context_state import home_resolver, io_safe, state_store  # noqa: E402
from cipher.verification import diff_guard  # noqa: E402

EXIT_OK = 0
EXIT_STOP_ACTIVE = 3


def _check_unified_stop(
    state_home: Path,
    env: Mapping[str, str] | None,
) -> tuple[bool, str | None]:
    active, reason = home_resolver.is_stop_active(env=env)
    if active:
        return True, reason

    stop_path = state_home / "STOP"
    if stop_path.exists():
        return True, f"STOP file present: {stop_path}"

    directives_path = state_home / "directives.yaml"
    for entry in home_resolver._load_directives(directives_path):
        status = str(entry.get("status", "")).strip().lower()
        directive = str(entry.get("directive", "")).strip().upper()
        if status == "active" and directive.startswith("STOP"):
            entry_id = entry.get("id", "?")
            return True, f"directives.yaml STOP active ({directives_path}): {entry_id}"

    return False, None


def run_pre_turn(
    *,
    workspace: str | Path,
    state_home: str | Path | None = None,
    run_id: str,
    query: str | None = None,
    target_files: list[str] | None = None,
    diff_lines: int = 0,
    task_type: str = "lookup",
    has_failure_log: bool = False,
    has_l3_doc: bool = True,
    is_audit_or_factual_claim: bool = False,
    r1_failed: bool = False,
    is_deterministic_r0: bool = False,
    timeout: int = 15,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Execute pre_turn hook sequence and return structured result with exit_code."""
    environ = os.environ if env is None else env
    safe_run_id = io_safe.validate_run_id(run_id)
    ws = Path(workspace)
    home = Path(state_home).expanduser() if state_home is not None else home_resolver.resolve_state_home(environ)

    # 1. Unified STOP & directives.yaml check
    stop_active, stop_reason = _check_unified_stop(home, environ)
    if stop_active:
        return {
            "ok": False,
            "stop_active": True,
            "stop_reason": stop_reason,
            "taint_state": home_resolver.read_taint(home, safe_run_id),
            "l1_tainted_files": [],
            "clean_context": None,
            "tier_decision": None,
            "diff_baseline_initialized": False,
            "exit_code": EXIT_STOP_ACTIVE,
        }

    bpath = home / "runs" / safe_run_id / "diff_baseline.json"
    can_refresh_baseline = (ws / ".git").exists() or bpath.is_file()
    refresh_cb = None if can_refresh_baseline else (lambda: None)

    # 2. Idempotent taint reconciliation sweep under run_state_lock
    with io_safe.run_state_lock(home, safe_run_id):
        if home_resolver.read_taint(home, safe_run_id) == home_resolver.TAINT_EXTERNAL:
            home_resolver.raise_taint(
                home,
                safe_run_id,
                workspace=ws,
                reason="pre_turn_reconcile",
                source="pre_turn",
                refresh_baseline_cb=refresh_cb,
            )

        # 3. Cross-session L1 taint check
        l1_tainted, l1_tainted_files = state_store.inspect_l1_taint(ws)
        if l1_tainted:
            home_resolver.raise_taint(
                home,
                safe_run_id,
                workspace=ws,
                reason=f"l1_taint_detected:{','.join(l1_tainted_files)}",
                source="pre_turn_l1",
                refresh_baseline_cb=refresh_cb,
            )

    # 4. Ensure diff_baseline.json is initialized for git workspaces
    if not bpath.is_file() and (ws / ".git").exists():
        diff_guard.capture_diff_baseline(ws, home, safe_run_id)

    # 5. CoT clearing + optional Cascade Gate routing
    clean_context = state_store.build_clean_turn_context(ws)
    tier_decision: dict[str, Any] | None = None
    if isinstance(query, str) and query.strip():
        tier_decision = cascade_gate.decide_tier(
            query,
            root=SNAPSHOT_ROOT,
            target_files=target_files,
            diff_lines=diff_lines,
            task_type=task_type,
            has_failure_log=has_failure_log,
            has_l3_doc=has_l3_doc,
            is_audit_or_factual_claim=is_audit_or_factual_claim,
            r1_failed=r1_failed,
            is_deterministic_r0=is_deterministic_r0,
            timeout=timeout,
        )

    return {
        "ok": True,
        "taint_state": home_resolver.read_taint(home, safe_run_id),
        "stop_active": False,
        "l1_tainted_files": l1_tainted_files,
        "clean_context": clean_context,
        "tier_decision": tier_decision,
        "diff_baseline_initialized": bpath.is_file(),
        "exit_code": EXIT_OK,
    }


def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="Muse Cipher pre_turn lifecycle hook")
    ap.add_argument("--workspace", default=".", help="Workspace directory path")
    ap.add_argument("--state-home", default=None, help="Override $STATE_HOME")
    ap.add_argument("--run-id", required=True, help="Active run_id")
    ap.add_argument("--query", default=None, help="Optional task query for Cascade Gate routing")
    ap.add_argument("--files", nargs="*", default=None, help="Target relative file paths")
    ap.add_argument("--diff-lines", type=int, default=0, help="Estimated diff line count")
    ap.add_argument("--task-type", default="lookup", help="Task type for Cascade Gate")
    ap.add_argument("--has-failure-log", action="store_true", help="Task includes failure log")
    ap.add_argument("--no-l3-doc", action="store_true", help="No indexed L3 doc available")
    ap.add_argument("--audit", action="store_true", help="Task is an audit or factual claim")
    ap.add_argument("--r1-failed", action="store_true", help="Previous R1 pass failed")
    ap.add_argument("--deterministic-r0", action="store_true", help="Deterministic R0 eligible")
    ap.add_argument("--timeout", type=int, default=15, help="Route subprocess timeout (seconds)")
    ap.add_argument("--json", action="store_true", help="Emit structured JSON output")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        result = run_pre_turn(
            workspace=args.workspace,
            state_home=args.state_home,
            run_id=args.run_id,
            query=args.query,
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
    except (OSError, ValueError, RuntimeError) as exc:
        err = {"ok": False, "error": str(exc), "exit_code": 1}
        if args.json:
            print(json.dumps(err, ensure_ascii=False))
        else:
            sys.stderr.write(f"ERROR: {exc}\n")
        return 1

    if args.json:
        print(json.dumps(result, ensure_ascii=False))
    else:
        if result.get("stop_active"):
            print(f"HALT_STOP_ACTIVE: {result.get('stop_reason')}")
        else:
            print(
                f"pre_turn ok taint={result['taint_state']} "
                f"l1_tainted={len(result['l1_tainted_files'])}"
            )
    return int(result["exit_code"])


if __name__ == "__main__":
    raise SystemExit(main())
