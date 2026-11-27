#!/usr/bin/env python3
"""Post-tool lifecycle hook (strict order R6-B3 / R7-M1): diff_guard -> taint -> stdout_guard -> watchdog/breaker."""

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

from cipher.action_interface import stdout_guard  # noqa: E402
from cipher.agent_control import loop_controller  # noqa: E402
from cipher.context_state import home_resolver, io_safe, state_store  # noqa: E402
from cipher.verification import diff_guard  # noqa: E402

EXIT_OK = 0
EXIT_DIFF_VIOLATION = 11
EXIT_WATCHDOG_OR_BREAKER = 13

_TAINTING_TOOLS = frozenset({"fetch_url", "fetch_web"})


def _read_repro_unlocked(state_home: Path, safe_run_id: str) -> bool:
    ev_path = state_home / "runs" / safe_run_id / "repro_evidence.json"
    if not ev_path.is_file() or ev_path.is_symlink():
        return False
    try:
        ev = json.loads(ev_path.read_text(encoding="utf-8"))
        return isinstance(ev, dict) and (ev.get("unlocked") is True)
    except (OSError, ValueError, json.JSONDecodeError):
        return False


def _resolve_task_id(workspace: Path, safe_run_id: str, explicit_task_id: str | None) -> str:
    if isinstance(explicit_task_id, str) and explicit_task_id.strip():
        return explicit_task_id.strip()
    spec_path = state_store.state_dir(workspace) / "task_spec.json"
    if spec_path.is_file() and not spec_path.is_symlink():
        try:
            spec = state_store.read_state_file(workspace, "task_spec.json")
            tid = spec.get("task_id")
            if isinstance(tid, str) and tid.strip():
                return tid.strip()
        except (OSError, ValueError, json.JSONDecodeError):
            pass
    return safe_run_id


def run_post_tool(
    *,
    workspace: str | Path,
    state_home: str | Path | None = None,
    run_id: str,
    tool_name: str,
    args: dict[str, Any] | None = None,
    tool_output: str = "",
    max_chars: int = 500,
    source_tainted: bool = False,
    raw_rag_any_tainted: bool = False,
    artifact_tainted: bool = False,
    taint_reason: str = "",
    progress_delta: int = 0,
    max_no_progress_turns: int = 3,
    max_identical_tool_ngram: int = 2,
    tool_failed: bool = False,
    error_sig: str | None = None,
    hypothesis: str = "",
    task_id: str | None = None,
    target_files: list[str] | None = None,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Execute post_tool in mandatory order: diff_guard -> taint -> stdout_guard -> watchdog/breaker."""
    environ = os.environ if env is None else env
    safe_run_id = io_safe.validate_run_id(run_id)
    if not isinstance(tool_name, str) or not tool_name.strip():
        raise ValueError("tool_name must be a non-empty string")

    ws = Path(workspace)
    home = Path(state_home).expanduser() if state_home is not None else home_resolver.resolve_state_home(environ)
    tool_clean = tool_name.strip()
    tool_args = dict(args) if isinstance(args, dict) else {}

    # STEP 1 (MANDATORY FIRST, BEFORE ANY HOST WRITE): diff_guard
    unlocked = _read_repro_unlocked(home, safe_run_id)
    protected_file = SNAPSHOT_ROOT / "config" / "protected_paths.txt"
    try:
        diff_res = diff_guard.verify_and_enforce_diff(
            ws,
            home,
            safe_run_id,
            unlocked=unlocked,
            protected_paths_file=protected_file,
        )
    except FileNotFoundError as exc:
        return {
            "ok": False,
            "diff_ok": False,
            "diff_violation": True,
            "violations": [{"type": "missing_diff_baseline", "reason": str(exc)}],
            "reverted": [],
            "taint_state": home_resolver.read_taint(home, safe_run_id),
            "stdout_guard": None,
            "watchdog": None,
            "breaker": None,
            "exit_code": EXIT_DIFF_VIOLATION,
        }

    if not diff_res.get("ok"):
        return {
            "ok": False,
            "diff_ok": False,
            "diff_violation": True,
            "violations": diff_res.get("violations", []),
            "reverted": diff_res.get("reverted", []),
            "taint_state": home_resolver.read_taint(home, safe_run_id),
            "stdout_guard": None,
            "watchdog": None,
            "breaker": None,
            "exit_code": EXIT_DIFF_VIOLATION,
        }

    # STEP 2 (MANDATORY BEFORE stdout_guard): Detect & propagate taint
    taint_triggers: list[str] = []
    if source_tainted:
        taint_triggers.append("source_tainted")
    if tool_clean.lower() in _TAINTING_TOOLS:
        taint_triggers.append(f"tool:{tool_clean.lower()}")
    if raw_rag_any_tainted:
        taint_triggers.append("raw_rag_any_tainted")
    if artifact_tainted:
        taint_triggers.append("artifact_tainted")

    if taint_triggers:
        bpath = home / "runs" / safe_run_id / "diff_baseline.json"
        can_refresh = (ws / ".git").exists() or bpath.is_file()
        reason_str = taint_reason.strip() if taint_reason.strip() else ",".join(taint_triggers)
        home_resolver.raise_taint(
            home,
            safe_run_id,
            workspace=ws,
            reason=reason_str,
            source=tool_clean,
            refresh_baseline_cb=None if can_refresh else (lambda: None),
        )

    # STEP 3: scrubber -> stdout_guard (writes full log, updates manifest, refreshes diff_baseline)
    sg_res = stdout_guard.capture_and_guard_output(
        output=tool_output,
        workspace=ws,
        state_home=home,
        run_id=safe_run_id,
        label=tool_clean,
        max_chars=max_chars,
        env=environ,
    )

    # STEP 4: Watchdog & Loop-Breaker (loop_controller)
    watchdog_res = loop_controller.record_turn(
        state_home=home,
        run_id=safe_run_id,
        tool_name=tool_clean,
        args=tool_args,
        progress_delta=progress_delta,
        max_no_progress_turns=max_no_progress_turns,
        max_identical_tool_ngram=max_identical_tool_ngram,
    )

    breaker_res: dict[str, Any] | None = None
    if tool_failed or (isinstance(error_sig, str) and error_sig.strip()):
        resolved_task_id = _resolve_task_id(ws, safe_run_id, task_id)
        eff_err = error_sig.strip() if isinstance(error_sig, str) and error_sig.strip() else "ERROR: tool_failed"
        breaker_res = loop_controller.record_failure_and_check_breaker(
            workspace=ws,
            state_home=home,
            run_id=safe_run_id,
            task_id=resolved_task_id,
            tool_name=tool_clean,
            args=tool_args,
            error_sig=eff_err,
            hypothesis=hypothesis,
            target_files=target_files,
        )

    halted = bool(watchdog_res.get("halt")) or bool(breaker_res and breaker_res.get("halt"))
    current_taint = home_resolver.read_taint(home, safe_run_id)

    return {
        "ok": not halted,
        "halt": halted,
        "diff_ok": True,
        "diff_violation": False,
        "violations": [],
        "reverted": [],
        "taint_state": current_taint,
        "stdout_guard": sg_res,
        "watchdog": watchdog_res,
        "breaker": breaker_res,
        "exit_code": EXIT_WATCHDOG_OR_BREAKER if halted else EXIT_OK,
    }


def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="Muse Cipher post_tool lifecycle hook")
    ap.add_argument("--workspace", default=".", help="Workspace directory path")
    ap.add_argument("--state-home", default=None, help="Override $STATE_HOME")
    ap.add_argument("--run-id", required=True, help="Active run_id")
    ap.add_argument("--tool-name", required=True, help="Tool name that just executed")
    ap.add_argument("--args-json", default="{}", help="JSON object of tool arguments")
    ap.add_argument("--args-file", default=None, help="Path to JSON file of tool arguments")
    ap.add_argument("--output", default="", help="Tool stdout/stderr text")
    ap.add_argument("--output-file", default=None, help="Path to file containing tool output")
    ap.add_argument("--output-stdin", action="store_true", help="Read tool output from stdin")
    ap.add_argument("--max-chars", type=int, default=500, help="Max context chars returned (default: 500)")
    ap.add_argument("--source-tainted", action="store_true", help="Mark source as external/tainted")
    ap.add_argument("--raw-rag-tainted", action="store_true", help="raw_rag reported any_tainted=True")
    ap.add_argument("--artifact-tainted", action="store_true", help="Sidechat/artifact tainted")
    ap.add_argument("--taint-reason", default="", help="Optional taint elevation reason")
    ap.add_argument("--progress-delta", type=int, default=0, help="Progress delta for Watchdog")
    ap.add_argument("--max-no-progress-turns", type=int, default=3, help="Watchdog streak threshold")
    ap.add_argument("--max-identical-tool-ngram", type=int, default=2, help="Watchdog N-gram threshold")
    ap.add_argument("--tool-failed", action="store_true", help="Mark tool call as failed for Loop-Breaker")
    ap.add_argument("--error-sig", default=None, help="Error signature for Loop-Breaker")
    ap.add_argument("--hypothesis", default="", help="Hypothesis text for dead_ends.jsonl")
    ap.add_argument("--task-id", default=None, help="Task ID for dead_ends.jsonl")
    ap.add_argument("--target-files", nargs="*", default=None, help="Target files for deterministic revert")
    ap.add_argument("--json", action="store_true", help="Emit structured JSON output")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        if args.args_file is not None:
            parsed_args = json.loads(Path(args.args_file).read_text(encoding="utf-8"))
        else:
            parsed_args = json.loads(args.args_json)
        if not isinstance(parsed_args, dict):
            raise ValueError("Tool args must decode to a JSON object")

        if args.output_file is not None:
            tool_output = Path(args.output_file).read_text(encoding="utf-8", errors="replace")
        elif args.output_stdin:
            tool_output = sys.stdin.read()
        else:
            tool_output = args.output

        result = run_post_tool(
            workspace=args.workspace,
            state_home=args.state_home,
            run_id=args.run_id,
            tool_name=args.tool_name,
            args=parsed_args,
            tool_output=tool_output,
            max_chars=args.max_chars,
            source_tainted=args.source_tainted,
            raw_rag_any_tainted=args.raw_rag_tainted,
            artifact_tainted=args.artifact_tainted,
            taint_reason=args.taint_reason,
            progress_delta=args.progress_delta,
            max_no_progress_turns=args.max_no_progress_turns,
            max_identical_tool_ngram=args.max_identical_tool_ngram,
            tool_failed=args.tool_failed,
            error_sig=args.error_sig,
            hypothesis=args.hypothesis,
            task_id=args.task_id,
            target_files=args.target_files,
        )
    except (OSError, ValueError, RuntimeError, json.JSONDecodeError) as exc:
        err = {"ok": False, "error": str(exc), "exit_code": 1}
        if args.json:
            print(json.dumps(err, ensure_ascii=False))
        else:
            sys.stderr.write(f"ERROR: {exc}\n")
        return 1

    if args.json:
        print(json.dumps(result, ensure_ascii=False))
    else:
        print(
            f"ok={result['ok']} diff_ok={result['diff_ok']} "
            f"taint={result['taint_state']} exit={result['exit_code']}"
        )
    return int(result["exit_code"])


if __name__ == "__main__":
    raise SystemExit(main())
