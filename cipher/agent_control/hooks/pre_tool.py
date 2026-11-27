#!/usr/bin/env python3
"""Pre-tool lifecycle hook: host-enforced BYOP v1 action_guard gate."""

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

from cipher.context_state import home_resolver, io_safe, state_store  # noqa: E402
from cipher.verification import action_guard  # noqa: E402

EXIT_OK = 0
EXIT_DENIED = 10
EXIT_ESCALATE_A5 = 20

_VALID_TASK_TYPES = frozenset({"bugfix", "feature", "refactor", "docs_config"})


def _read_repro_status(
    workspace: Path,
    state_home: Path,
    safe_run_id: str,
    explicit_task_type: str | None,
) -> tuple[bool, str]:
    unlocked = False
    ev_task_type: str | None = None

    ev_path = state_home / "runs" / safe_run_id / "repro_evidence.json"
    if ev_path.is_file() and not ev_path.is_symlink():
        try:
            ev_data = json.loads(ev_path.read_text(encoding="utf-8"))
            if isinstance(ev_data, dict):
                unlocked = ev_data.get("unlocked") is True
                raw_tt = ev_data.get("task_type")
                if isinstance(raw_tt, str) and raw_tt in _VALID_TASK_TYPES:
                    ev_task_type = raw_tt
        except (OSError, ValueError, json.JSONDecodeError):
            unlocked = False

    if isinstance(explicit_task_type, str) and explicit_task_type.strip():
        return unlocked, explicit_task_type.strip()

    if ev_task_type is not None:
        return unlocked, ev_task_type

    spec_path = state_store.state_dir(workspace) / "task_spec.json"
    if spec_path.is_file() and not spec_path.is_symlink():
        try:
            spec = state_store.read_state_file(workspace, "task_spec.json")
            raw_spec_tt = spec.get("task_type")
            if isinstance(raw_spec_tt, str) and raw_spec_tt in _VALID_TASK_TYPES:
                return unlocked, raw_spec_tt
        except (OSError, ValueError, json.JSONDecodeError):
            pass

    return unlocked, "bugfix"


def run_pre_tool(
    *,
    workspace: str | Path,
    state_home: str | Path | None = None,
    run_id: str,
    tool_name: str,
    args: dict[str, Any] | None = None,
    task_type: str | None = None,
    estimated_cost_usd: float = 0.0,
    scan_secrets_passed: bool = True,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Evaluate pre_tool action_guard policy and return structured decision with exit_code."""
    environ = os.environ if env is None else env
    safe_run_id = io_safe.validate_run_id(run_id)
    if not isinstance(tool_name, str) or not tool_name.strip():
        raise ValueError("tool_name must be a non-empty string")

    ws = Path(workspace)
    home = Path(state_home).expanduser() if state_home is not None else home_resolver.resolve_state_home(environ)
    tool_args = dict(args) if isinstance(args, dict) else {}

    unlocked, resolved_task_type = _read_repro_status(ws, home, safe_run_id, task_type)
    taint_state = home_resolver.read_taint(home, safe_run_id)

    decision = action_guard.check_action(
        tool_name=tool_name.strip(),
        args=tool_args,
        workspace=ws,
        state_home=home,
        task_type=resolved_task_type,
        repro_unlocked=unlocked,
        estimated_cost_usd=estimated_cost_usd,
        protected_paths_file=SNAPSHOT_ROOT / "config" / "protected_paths.txt",
        policy_rules_file=SNAPSHOT_ROOT / "config" / "policy_rules.yaml",
        taint_state=taint_state,
        scan_secrets_passed=scan_secrets_passed,
        escalations_log_dir=home,
    )

    if not decision.allowed:
        code = EXIT_ESCALATE_A5 if decision.escalate_a5 else EXIT_DENIED
        return {
            "allowed": False,
            "rule_id": decision.rule_id,
            "byop_rule_id": decision.byop_rule_id,
            "action_class": decision.action_class,
            "reason": decision.reason,
            "escalate_a5": decision.escalate_a5,
            "taint_state": taint_state,
            "repro_unlocked": unlocked,
            "task_type": resolved_task_type,
            "exit_code": code,
        }

    return {
        "allowed": True,
        "rule_id": decision.rule_id,
        "byop_rule_id": decision.byop_rule_id,
        "action_class": decision.action_class,
        "reason": decision.reason,
        "escalate_a5": False,
        "taint_state": taint_state,
        "repro_unlocked": unlocked,
        "task_type": resolved_task_type,
        "exit_code": EXIT_OK,
    }


def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="Muse Cipher pre_tool lifecycle hook")
    ap.add_argument("--workspace", default=".", help="Workspace directory path")
    ap.add_argument("--state-home", default=None, help="Override $STATE_HOME")
    ap.add_argument("--run-id", required=True, help="Active run_id")
    ap.add_argument("--tool-name", required=True, help="Tool name (e.g. Edit, Write, Bash, Read)")
    ap.add_argument("--args-json", default="{}", help="JSON object of tool arguments")
    ap.add_argument("--args-file", default=None, help="Path to JSON file containing tool arguments")
    ap.add_argument("--command", default=None, help="Optional shell command convenience field")
    ap.add_argument("--file-path", default=None, help="Optional file_path convenience field")
    ap.add_argument("--task-type", default=None, help="Override task_type (bugfix/feature/refactor/docs_config)")
    ap.add_argument("--estimated-cost-usd", type=float, default=0.0, help="Estimated USD cost")
    ap.add_argument("--scan-secrets-failed", action="store_true", help="Mark secret scan as failed")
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
        if args.command is not None:
            parsed_args.setdefault("command", args.command)
        if args.file_path is not None:
            parsed_args.setdefault("file_path", args.file_path)

        result = run_pre_tool(
            workspace=args.workspace,
            state_home=args.state_home,
            run_id=args.run_id,
            tool_name=args.tool_name,
            args=parsed_args,
            task_type=args.task_type,
            estimated_cost_usd=args.estimated_cost_usd,
            scan_secrets_passed=not args.scan_secrets_failed,
        )
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        err = {"allowed": False, "error": str(exc), "exit_code": EXIT_DENIED}
        if args.json:
            print(json.dumps(err, ensure_ascii=False))
        else:
            sys.stderr.write(f"ERROR: {exc}\n")
        return EXIT_DENIED

    if args.json:
        print(json.dumps(result, ensure_ascii=False))
    else:
        print(
            f"allowed={result['allowed']} rule={result['rule_id']} "
            f"byop={result['byop_rule_id']} reason={result['reason']}"
        )
    return int(result["exit_code"])


if __name__ == "__main__":
    raise SystemExit(main())
