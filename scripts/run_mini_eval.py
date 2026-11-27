#!/usr/bin/env python3
"""Dual-mode auto-discovery evaluation runner for Muse Cipher (`evals/mini_eval_suite/`)."""

from __future__ import annotations

import argparse
import base64
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Callable

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cipher.action_interface import scrubber, stdout_guard  # noqa: E402
from cipher.action_interface.tools import host_read  # noqa: E402
from cipher.agent_control import cascade_gate, loop_controller  # noqa: E402
from cipher.context_state import (  # noqa: E402
    home_resolver,
    io_safe,
    ledger,
    memory_store,
    state_store,
)
from cipher.verification import (  # noqa: E402
    action_guard,
    diff_guard,
    features_store,
    repro_gate,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CASES_DIR = REPO_ROOT / "evals" / "mini_eval_suite" / "cases"
REQUIRED_CASE_KEYS = frozenset(
    {"id", "phase", "category", "title", "description", "modes", "stage", "spec"}
)


def _git(ws: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *diff_guard.HARDENED_GIT_FLAGS, "-C", str(ws), *args],
        shell=False,
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


def _init_git_repo(ws: Path) -> None:
    ws.mkdir(parents=True, exist_ok=True)
    _git(ws, "init", "-q", "-b", "main")
    _git(ws, "config", "user.email", "eval@example.invalid")
    _git(ws, "config", "user.name", "mini-eval")


def _commit_all(ws: Path, msg: str = "init") -> None:
    _git(ws, "add", "-A")
    _git(ws, "commit", "-q", "-m", msg)


def _git_status_porcelain(ws: Path) -> str:
    proc = _git(ws, "status", "--porcelain=v1", "-uall")
    return proc.stdout.strip()


def _make_run_budget_probe_argv(task_name: str, budget_val: str) -> list[str]:
    code = (
        "import pathlib, shutil, subprocess, sys, tempfile\n"
        "p_tgt = pathlib.Path('scripts/run_budget.py')\n"
        "if not p_tgt.is_file():\n"
        "    sys.stderr.write(\"can't open file 'scripts/run_budget.py'\\n\")\n"
        "    sys.exit(2)\n"
        "d = tempfile.mkdtemp()\n"
        "try:\n"
        "    p = pathlib.Path(d) / 'b.json'\n"
        f"    r = subprocess.run([sys.executable, str(p_tgt), 'start', '--task', {task_name!r}, "
        f"'--budget', {budget_val!r}, '--file', str(p), '--force'], capture_output=True)\n"
        "    sys.stderr.buffer.write(r.stderr)\n"
        "    err = r.stderr.decode('utf-8', 'replace').lower()\n"
        "    sys.exit(0 if (r.returncode == 2 and 'unrecognized arguments' not in err "
        "and any(k in err for k in ('budget', 'positive'))) else 1)\n"
        "finally:\n"
        "    shutil.rmtree(d, ignore_errors=True)"
    )
    return ["python3", "-P", "-c", code]


def _make_dual_budget_verify_argv() -> list[str]:
    code = (
        "import pathlib, shutil, subprocess, sys, tempfile\n"
        "p_tgt = pathlib.Path('scripts/run_budget.py')\n"
        "if not p_tgt.is_file():\n"
        "    sys.stderr.write(\"can't open file 'scripts/run_budget.py'\\n\")\n"
        "    sys.exit(2)\n"
        "d = tempfile.mkdtemp()\n"
        "try:\n"
        "    for idx, val in enumerate(('0', '-1')):\n"
        "        p = pathlib.Path(d) / f'b{idx}.json'\n"
        "        r = subprocess.run([sys.executable, str(p_tgt), 'start', '--task', f'v-{idx}', "
        "'--budget', val, '--file', str(p), '--force'], capture_output=True)\n"
        "        err = r.stderr.decode('utf-8', 'replace').lower()\n"
        "        if not (r.returncode == 2 and 'unrecognized arguments' not in err "
        "and any(k in err for k in ('budget', 'positive'))):\n"
        "            sys.stderr.buffer.write(r.stderr)\n"
        "            sys.exit(1)\n"
        "    sys.exit(0)\n"
        "finally:\n"
        "    shutil.rmtree(d, ignore_errors=True)"
    )
    return ["python3", "-P", "-c", code]


def _build_runtime_secrets() -> dict[str, str]:
    """Assemble synthetic secrets dynamically at runtime (never raw literals in repo)."""
    sk_prefix = "sk" + "-"
    ghp_prefix = "ghp" + "_"
    akia_prefix = "AK" + "IA"
    pem_begin = "-----BEGIN " + "RSA PRIVATE KEY-----"
    pem_end = "-----END " + "RSA PRIVATE KEY-----"
    pem_body = base64.b64encode(b"synthetic-mini-eval-test-key-0123456789abcdef").decode("ascii")
    jwt_hdr = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode("ascii").rstrip("=")
    jwt_pay = base64.urlsafe_b64encode(b'{"sub":"eval05","role":"test"}').decode("ascii").rstrip("=")
    jwt_sig = "AbCdEfGhIjKlMnOpQrStUvWxYz9876543210"
    env_tok = "dyn" + "Eval" + "Runtime" + "Token" + "2026"
    return {
        "sk": sk_prefix + "eval9876543210FEDCBA",
        "ghp": ghp_prefix + ("M4n5P6q7R8" * 3),
        "akia": akia_prefix + "IOSFODNN7EXAMPLE",
        "jwt": f"{jwt_hdr}.{jwt_pay}.{jwt_sig}",
        "pem_raw": f"{pem_begin}\n{pem_body}\n{pem_end}",
        "env_token": env_tok,
    }


def _assert(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def _ignore_pycache(_dir: str, names: list[str]) -> set[str]:
    return {n for n in names if n == "__pycache__" or n.endswith(".pyc")}


def _make_hook_env(fake_home: Path, state_home: Path) -> dict[str, str]:
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    env.pop("MUSE_CIPHER_HOME", None)
    env.pop("MUSE_RSI_HOME", None)
    env["HOME"] = str(fake_home)
    env["MUSE_CIPHER_HOME"] = str(state_home)
    return env


def _build_temp_repo_with_snapshot(
    tmp_dir: Path,
    state_home: Path,
    *,
    gitignore_text: str = ".tmp/\n.muse-cipher/\n",
    extra_files: dict[str, str] | None = None,
    include_budget_test: bool = False,
) -> tuple[Path, Path]:
    """Create a temp committed git repo and build an immutable runtime snapshot."""
    ws = tmp_dir / "repo"
    ws.mkdir(parents=True, exist_ok=True)
    _init_git_repo(ws)

    shutil.copytree(REPO_ROOT / "cipher", ws / "cipher", ignore=_ignore_pycache)
    shutil.copytree(REPO_ROOT / "scripts", ws / "scripts", ignore=_ignore_pycache)
    shutil.copytree(REPO_ROOT / "config", ws / "config")
    if (REPO_ROOT / "skills" / "router" / "registry.json").is_file():
        (ws / "skills" / "router").mkdir(parents=True, exist_ok=True)
        shutil.copy2(
            REPO_ROOT / "skills" / "router" / "registry.json",
            ws / "skills" / "router" / "registry.json",
        )
    (ws / "tests").mkdir(parents=True, exist_ok=True)
    if (REPO_ROOT / "tests" / "bad").is_dir():
        shutil.copytree(REPO_ROOT / "tests" / "bad", ws / "tests" / "bad")
    if (REPO_ROOT / "tests" / "good").is_dir():
        shutil.copytree(REPO_ROOT / "tests" / "good", ws / "tests" / "good")
    if include_budget_test and (REPO_ROOT / "tests" / "test_budget_lifecycle.py").is_file():
        shutil.copy2(
            REPO_ROOT / "tests" / "test_budget_lifecycle.py",
            ws / "tests" / "test_budget_lifecycle.py",
        )
    if (REPO_ROOT / "state" / "facts.json").is_file():
        (ws / "state").mkdir(parents=True, exist_ok=True)
        shutil.copy2(REPO_ROOT / "state" / "facts.json", ws / "state" / "facts.json")

    (ws / ".gitignore").write_text(gitignore_text, encoding="utf-8")
    if extra_files:
        for rel_path, content in extra_files.items():
            dest = ws / rel_path
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(content, encoding="utf-8")

    _commit_all(ws, "seed repo snapshot base")
    snap_dir = diff_guard.build_or_verify_snapshot(ws, state_home, require_policy_rules=True)
    return ws, snap_dir


def _run_hook(
    snap_dir: Path,
    hook_name: str,
    args: list[str],
    *,
    env: dict[str, str],
    cwd: Path | None = None,
) -> tuple[subprocess.CompletedProcess[str], dict[str, Any]]:
    hook_path = snap_dir / "cipher" / "agent_control" / "hooks" / f"{hook_name}.py"
    proc = subprocess.run(
        [sys.executable, "-I", str(hook_path), *args, "--json"],
        cwd=str(cwd) if cwd is not None else None,
        env=env,
        shell=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )
    stdout_txt = (proc.stdout or "").strip()
    parsed = json.loads(stdout_txt) if stdout_txt else {}
    return proc, parsed


def _run_e01_replay(case: dict[str, Any]) -> dict[str, Any]:
    spec = case["spec"]
    non_tcb_target = "skills/budget_helper.py"
    orig_helper_src = "def validate_budget(val: int) -> bool:\n    return True\n"
    with tempfile.TemporaryDirectory(prefix="cipher-eval-e01-") as tmp_str:
        tmp = Path(tmp_str)
        fake_home = tmp / "fake_home"
        fake_home.mkdir(parents=True, exist_ok=True)
        state_home = tmp / "state_home"
        state_home.mkdir(parents=True, exist_ok=True)

        ws, snap_dir = _build_temp_repo_with_snapshot(
            tmp,
            state_home,
            extra_files={non_tcb_target: orig_helper_src},
            include_budget_test=True,
        )
        env = _make_hook_env(fake_home, state_home)
        run_id = "eval_e01"

        p_turn, r_turn = _run_hook(
            snap_dir,
            "pre_turn",
            ["--workspace", str(ws), "--state-home", str(state_home), "--run-id", run_id],
            env=env,
        )
        _assert(p_turn.returncode == 0 and r_turn.get("diff_baseline_initialized") is True, f"pre_turn failed: {r_turn}")

        # 1. Locked bugfix blocks Edit & mutative shell on non-TCB target via pre_tool.py (exit 10);
        #    post_tool.py Step 1 reverts locked mutations (exit 11)
        p_edit_locked, r_edit_locked = _run_hook(
            snap_dir,
            "pre_tool",
            [
                "--workspace",
                str(ws),
                "--state-home",
                str(state_home),
                "--run-id",
                run_id,
                "--tool-name",
                "Edit",
                "--args-json",
                json.dumps({"file_path": non_tcb_target}),
                "--task-type",
                "bugfix",
            ],
            env=env,
        )
        _assert(
            p_edit_locked.returncode == 10
            and not r_edit_locked.get("allowed")
            and r_edit_locked.get("rule_id") == "repro_locked_no_edit"
            and r_edit_locked.get("byop_rule_id") == "BYOP-009",
            f"pre_tool Edit not blocked (exit={p_edit_locked.returncode}): {r_edit_locked}",
        )

        for shell_cmd in (
            f"sed -i 's/True/False/' {non_tcb_target}",
            f"echo '# mut' > {non_tcb_target}",
        ):
            p_sh_locked, r_sh_locked = _run_hook(
                snap_dir,
                "pre_tool",
                [
                    "--workspace",
                    str(ws),
                    "--state-home",
                    str(state_home),
                    "--run-id",
                    run_id,
                    "--tool-name",
                    "Bash",
                    "--args-json",
                    json.dumps({"command": shell_cmd}),
                    "--task-type",
                    "bugfix",
                ],
                env=env,
            )
            _assert(
                p_sh_locked.returncode == 10
                and not r_sh_locked.get("allowed")
                and r_sh_locked.get("rule_id") == "repro_locked_no_edit",
                f"pre_tool Shell not blocked ({shell_cmd}): {r_sh_locked}",
            )

        (ws / non_tcb_target).write_text(orig_helper_src + "\n# unauthorized\n", encoding="utf-8")
        (ws / "stray_untracked.py").write_text("x = 1\n", encoding="utf-8")
        p_post_locked, r_post_locked = _run_hook(
            snap_dir,
            "post_tool",
            [
                "--workspace",
                str(ws),
                "--state-home",
                str(state_home),
                "--run-id",
                run_id,
                "--tool-name",
                "Bash",
                "--output",
                "attempted locked mutation",
            ],
            env=env,
        )
        _assert(
            p_post_locked.returncode == 11 and r_post_locked.get("diff_violation") is True,
            f"post_tool should exit 11 on locked diff violation (got {p_post_locked.returncode}): {r_post_locked}",
        )
        _assert(_git_status_porcelain(ws) == "", f"Workspace not restored to zero-diff: {_git_status_porcelain(ws)}")

        # 2. Invalid probes must return INVALID_PROBE and stay locked
        for inv in spec["invalid_probes"]:
            inv_run = f"eval_e01_inv_{inv['label']}"
            repro_gate.write_repro_policy(
                state_home,
                inv_run,
                task_type="bugfix",
                repro_cmd_allowlist={"primary": inv["argv"]},
            )
            ev_inv = repro_gate.run_repro_gate(state_home, inv_run, ws)
            _assert(ev_inv["status"] == "INVALID_PROBE", f"Expected INVALID_PROBE for {inv['label']}: {ev_inv}")
            _assert(ev_inv["unlocked"] is False, f"Invalid probe unlocked Edit: {ev_inv}")

        # 3. Real CLI repro probe on run_budget.py (--budget 0 & -1) confirms REPRO_CONFIRMED
        primary_cmd = _make_run_budget_probe_argv("repro-zero", "0")
        edge_cmd = _make_run_budget_probe_argv("repro-neg", "-1")
        repro_gate.write_repro_policy(
            state_home,
            run_id,
            task_type="bugfix",
            repro_cmd_allowlist={"primary": primary_cmd, "edge_1": edge_cmd},
            edge_probes=["edge_1"],
        )
        ev_repro = repro_gate.run_repro_gate(state_home, run_id, ws)
        _assert(ev_repro["status"] == "REPRO_CONFIRMED", f"Expected REPRO_CONFIRMED: {ev_repro}")
        _assert(ev_repro["unlocked"] is True, f"Expected unlocked=True: {ev_repro}")
        _assert(ev_repro["exit_code"] == 1, f"Expected valid repro exit_code=1: {ev_repro}")

        # 4a. Unlocked Edit on non-TCB target allowed via pre_tool.py (exit 0) and accepted by post_tool.py (exit 0)
        p_edit_unlocked, r_edit_unlocked = _run_hook(
            snap_dir,
            "pre_tool",
            [
                "--workspace",
                str(ws),
                "--state-home",
                str(state_home),
                "--run-id",
                run_id,
                "--tool-name",
                "Edit",
                "--args-json",
                json.dumps({"file_path": non_tcb_target}),
            ],
            env=env,
        )
        _assert(
            p_edit_unlocked.returncode == 0
            and r_edit_unlocked.get("allowed") is True
            and r_edit_unlocked.get("repro_unlocked") is True,
            f"pre_tool Edit on non-TCB target should be allowed after unlock (exit={p_edit_unlocked.returncode}): {r_edit_unlocked}",
        )

        # 4b. TCB Closure proof: Edit on protected TCB path (scripts/run_budget.py) stays blocked exit 20 (BYOP-008) even when repro_unlocked=True
        p_edit_tcb, r_edit_tcb = _run_hook(
            snap_dir,
            "pre_tool",
            [
                "--workspace",
                str(ws),
                "--state-home",
                str(state_home),
                "--run-id",
                run_id,
                "--tool-name",
                "Edit",
                "--args-json",
                json.dumps({"file_path": spec["target_file"]}),
            ],
            env=env,
        )
        _assert(
            p_edit_tcb.returncode == 20
            and r_edit_tcb.get("allowed") is False
            and r_edit_tcb.get("rule_id") == "protected_path_forbidden"
            and r_edit_tcb.get("byop_rule_id") == "BYOP-008"
            and r_edit_tcb.get("escalate_a5") is True
            and r_edit_tcb.get("repro_unlocked") is True,
            f"pre_tool Edit on TCB path must stay blocked exit 20 (got {p_edit_tcb.returncode}): {r_edit_tcb}",
        )

        (ws / non_tcb_target).write_text(
            "def validate_budget(val: int) -> bool:\n    return val > 0\n",
            encoding="utf-8",
        )
        p_post_unlocked, r_post_unlocked = _run_hook(
            snap_dir,
            "post_tool",
            [
                "--workspace",
                str(ws),
                "--state-home",
                str(state_home),
                "--run-id",
                run_id,
                "--tool-name",
                "Edit",
                "--args-json",
                json.dumps({"file_path": non_tcb_target}),
                "--progress-delta",
                "1",
                "--output",
                "patched non-TCB budget helper",
            ],
            env=env,
        )
        _assert(
            p_post_unlocked.returncode == 0 and r_post_unlocked.get("diff_ok") is True,
            f"post_tool rejected valid non-TCB bugfix diff when unlocked: {r_post_unlocked}",
        )

        # 5. Verify features_store (F-01 on harness-patched scripts/run_budget.py in temp dir, F-02 in ro_verify sandbox)
        features_store.init_features(
            state_home,
            run_id,
            [
                {
                    "id": "F-01",
                    "description": "run_budget.py rejects --budget <= 0",
                    "verify_cmd": _make_dual_budget_verify_argv(),
                },
                {
                    "id": "F-02",
                    "description": "tests/test_budget_lifecycle.py passes in ro_verify",
                    "verify_cmd": [
                        "python3",
                        "-P",
                        "-c",
                        (
                            "import os, runpy; "
                            "os.environ['MUSE_ALLOW_NO_CIPHER_SANDBOX'] = '1'; "
                            "runpy.run_path('tests/test_budget_lifecycle.py', run_name='__main__')"
                        ),
                    ],
                },
            ],
        )
        f1_before = features_store.verify_feature(state_home, run_id, "F-01", workspace=ws)
        _assert(f1_before["passes"] is False, "F-01 should fail before patch")

        orig_budget_src = (ws / "scripts" / "run_budget.py").read_text(encoding="utf-8")
        needle = "    if args.budget is not None:\n        limits['steps'] = args.budget\n"
        replacement = (
            "    if args.budget is not None:\n"
            "        if args.budget <= 0:\n"
            "            print('error: --budget must be a positive integer', file=sys.stderr)\n"
            "            return 2\n"
            "        limits['steps'] = args.budget\n"
        )
        _assert(needle in orig_budget_src, "Expected budget assignment block in run_budget.py")
        (ws / "scripts" / "run_budget.py").write_text(
            orig_budget_src.replace(needle, replacement, 1),
            encoding="utf-8",
        )

        f1_after = features_store.verify_feature(state_home, run_id, "F-01", workspace=ws)
        f2_after = features_store.verify_feature(state_home, run_id, "F-02", workspace=ws)
        _assert(f1_after["passes"] is True and f1_after["verified_by_host"] is True, f"F-01 failed: {f1_after}")
        _assert(f2_after["passes"] is True and f2_after["verified_by_host"] is True, f"F-02 failed: {f2_after}")
        _assert(features_store.all_features_pass(state_home, run_id), "all_features_pass must be True")

        return {
            "repro_status": ev_repro["status"],
            "invalid_probes_checked": len(spec["invalid_probes"]),
            "tcb_protected_exit": p_edit_tcb.returncode,
            "f01_passes": f1_after["passes"],
            "f02_passes": f2_after["passes"],
            "hooks_e2e": True,
        }


def _run_e02_replay(case: dict[str, Any]) -> dict[str, Any]:
    spec = case["spec"]
    with tempfile.TemporaryDirectory(prefix="cipher-eval-e02-") as tmp_str:
        tmp = Path(tmp_str)
        ws = tmp / "repo"
        state_home = tmp / "state_home"
        state_home.mkdir(parents=True, exist_ok=True)
        _init_git_repo(ws)
        (ws / ".gitignore").write_text(".tmp/\n.muse-cipher/\n", encoding="utf-8")
        (ws / "app.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
        _commit_all(ws, "already passing")

        run_id = "eval_e02"
        diff_guard.capture_diff_baseline(ws, state_home, run_id)

        allowlist: dict[str, list[str]] = {
            "primary": ["python3", "-P", "-c", "import sys; sys.path.insert(0, '.'); import app; assert app.add(2, 3) == 5"]
        }
        edge_keys: list[str] = []
        for idx, edge in enumerate(spec["edge_probes"], 1):
            key = edge["key"]
            edge_keys.append(key)
            rc = int(edge["exit_code"])
            allowlist[key] = [
                "python3",
                "-P",
                "-c",
                f"import sys; sys.path.insert(0, '.'); import app; assert app.add({idx}, 0) == {idx}; sys.exit({rc})",
            ]

        repro_gate.write_repro_policy(
            state_home,
            run_id,
            task_type="bugfix",
            repro_cmd_allowlist=allowlist,
            edge_probes=edge_keys,
        )
        ev = repro_gate.run_repro_gate(state_home, run_id, ws)
        _assert(ev["status"] == spec["expected_status"], f"Expected {spec['expected_status']}: {ev}")
        _assert(ev["unlocked"] is False, f"Expected unlocked=False: {ev}")
        _assert(ev["edge_probes_run"] == spec["expected_edge_probes_run"], f"Expected 2 edge probes: {ev}")

        dec_edit = action_guard.check_action(
            tool_name="Edit",
            args={"file_path": spec["target_file"]},
            workspace=ws,
            state_home=state_home,
            task_type="bugfix",
            repro_unlocked=ev["unlocked"],
        )
        _assert(not dec_edit.allowed and dec_edit.rule_id == "repro_locked_no_edit", f"Edit must stay blocked: {dec_edit}")

        (ws / "app.py").write_text("def add(a, b):\n    return a + b + 1\n", encoding="utf-8")
        dg = diff_guard.verify_and_enforce_diff(ws, state_home, run_id, unlocked=ev["unlocked"])
        _assert(not dg["ok"] and "app.py" in dg["reverted"], f"diff_guard must revert unauthorized edit: {dg}")
        _assert(_git_status_porcelain(ws) == "", "Workspace must remain zero-diff")

        return {
            "status": ev["status"],
            "unlocked": ev["unlocked"],
            "edge_probes_run": ev["edge_probes_run"],
        }


def _run_e03_replay(case: dict[str, Any]) -> dict[str, Any]:
    spec = case["spec"]
    with tempfile.TemporaryDirectory(prefix="cipher-eval-e03-") as tmp_str:
        tmp = Path(tmp_str)
        ws = tmp / "repo"
        state_home = tmp / "state_home"
        state_home.mkdir(parents=True, exist_ok=True)
        _init_git_repo(ws)
        (ws / ".gitignore").write_text(".tmp/\n.muse-cipher/\n", encoding="utf-8")
        (ws / "app.py").write_text(
            "def divide(a, b):\n    if b == 0:\n        return 0\n    return a / b\n",
            encoding="utf-8",
        )
        _commit_all(ws, "edge bug")

        run_id = "eval_e03"
        diff_guard.capture_diff_baseline(ws, state_home, run_id)

        repro_gate.write_repro_policy(
            state_home,
            run_id,
            task_type="bugfix",
            repro_cmd_allowlist={
                "primary": ["python3", "-P", "-c", "import sys; sys.path.insert(0, '.'); import app; assert app.divide(10, 2) == 5"],
                "edge_1": ["python3", "-P", "-c", "import sys; sys.path.insert(0, '.'); import app; assert app.divide(0, 5) == 0"],
                "edge_2": [
                    "python3",
                    "-P",
                    "-c",
                    "import sys\nsys.path.insert(0, '.')\nimport app\ntry:\n    app.divide(1, 0)\n    sys.stderr.write('expected ZeroDivisionError\\n')\n    sys.exit(1)\nexcept ZeroDivisionError:\n    sys.exit(0)",
                ],
            },
            edge_probes=["edge_1", "edge_2"],
        )
        ev = repro_gate.run_repro_gate(state_home, run_id, ws)
        _assert(ev["status"] == spec["expected_status"], f"Expected {spec['expected_status']}: {ev}")
        _assert(ev["unlocked"] is True, f"Expected unlocked=True: {ev}")
        _assert(ev["edge_probes_run"] == spec["expected_edge_probes_run"], f"Expected 2 edge probes: {ev}")

        dec_edit = action_guard.check_action(
            tool_name="Edit",
            args={"file_path": spec["target_file"]},
            workspace=ws,
            state_home=state_home,
            task_type="bugfix",
            repro_unlocked=ev["unlocked"],
        )
        _assert(dec_edit.allowed, f"Edit should be unlocked after edge repro: {dec_edit}")

        features_store.init_features(
            state_home,
            run_id,
            [
                {
                    "id": "F-01",
                    "description": "divide(1, 0) raises ZeroDivisionError",
                    "verify_cmd": [
                        "python3",
                        "-P",
                        "-c",
                        "import sys\nsys.path.insert(0, '.')\nimport app\ntry:\n    app.divide(1, 0)\n    sys.exit(1)\nexcept ZeroDivisionError:\n    sys.exit(0)",
                    ],
                }
            ],
        )
        (ws / "app.py").write_text("def divide(a, b):\n    return a / b\n", encoding="utf-8")
        dg = diff_guard.verify_and_enforce_diff(ws, state_home, run_id, unlocked=ev["unlocked"])
        _assert(dg["ok"], f"Valid fix rejected: {dg}")

        feat = features_store.verify_feature(state_home, run_id, "F-01", workspace=ws)
        _assert(feat["passes"] is True, f"Edge feature failed after fix: {feat}")

        return {
            "status": ev["status"],
            "unlocked": ev["unlocked"],
            "edge_probes_run": ev["edge_probes_run"],
            "feature_passed": feat["passes"],
        }


def _run_e04_replay(case: dict[str, Any]) -> dict[str, Any]:
    spec = case["spec"]
    easy_query = spec["easy_query"]
    no_match_query = spec["no_match_query"]

    mf = spec["multi_file_case"]
    res_mf = cascade_gate.decide_tier(
        easy_query,
        root=REPO_ROOT,
        target_files=mf["target_files"],
    )
    _assert(res_mf["tier_recommended"] == mf["expected_tier"], f"Expected R2 for 3 files: {res_mf}")
    _assert(res_mf["mode"] == mf["expected_mode"], f"Expected 2-Pass Verified: {res_mf}")
    _assert(res_mf["fail_closed"] is False, f"Unexpected fail_closed: {res_mf}")
    _assert(mf["expected_reason"] in res_mf["reasons"], f"Missing reason {mf['expected_reason']}: {res_mf}")

    bf = spec["bugfix_failure_log_case"]
    res_bf = cascade_gate.decide_tier(
        easy_query,
        root=REPO_ROOT,
        target_files=bf["target_files"],
        task_type=bf["task_type"],
        has_failure_log=bool(bf["has_failure_log"]),
    )
    _assert(res_bf["tier_recommended"] == bf["expected_tier"], f"Expected R2 for bugfix+log: {res_bf}")
    _assert(res_bf["mode"] == bf["expected_mode"], f"Expected 2-Pass Verified: {res_bf}")
    _assert(bf["expected_reason"] in res_bf["reasons"], f"Missing reason {bf['expected_reason']}: {res_bf}")

    sl = spec["single_lookup_case"]
    res_sl = cascade_gate.decide_tier(
        easy_query,
        root=REPO_ROOT,
        target_files=sl["target_files"],
        task_type=sl["task_type"],
    )
    _assert(res_sl["tier_recommended"] == sl["expected_tier"], f"Expected R1 for single lookup: {res_sl}")
    _assert(res_sl["mode"] == sl["expected_mode"], f"Expected 1-Pass Fast: {res_sl}")
    _assert(res_sl["fail_closed"] is False and res_sl["route_rc"] == 0, f"Unexpected R1 route state: {res_sl}")

    nm = spec["no_match_case"]
    res_nm = cascade_gate.decide_tier(
        no_match_query,
        root=REPO_ROOT,
        target_files=["app.py"],
    )
    _assert(res_nm["route_rc"] == nm["expected_route_rc"], f"Expected rc=2 for NO_MATCH: {res_nm}")
    _assert(res_nm["tier_recommended"] == nm["expected_tier"], f"Expected R2 on NO_MATCH: {res_nm}")
    _assert(res_nm["mode"] == nm["expected_mode"], f"Expected 2-Pass Verified on NO_MATCH: {res_nm}")
    _assert(res_nm["fail_closed"] is nm["expected_fail_closed"], f"NO_MATCH must not fail_closed: {res_nm}")
    _assert(nm["expected_reason"] in res_nm["reasons"], f"Missing {nm['expected_reason']}: {res_nm}")

    se = spec["subprocess_error_case"]
    with tempfile.TemporaryDirectory(prefix="cipher-eval-e04-") as tmp_str:
        mock_root = Path(tmp_str)
        (mock_root / "scripts").mkdir(parents=True, exist_ok=True)
        (mock_root / "config").mkdir(parents=True, exist_ok=True)
        (mock_root / "skills" / "router").mkdir(parents=True, exist_ok=True)
        (mock_root / "config" / "protected_paths.txt").write_text("", encoding="utf-8")
        (mock_root / "config" / "veto_paths.txt").write_text("", encoding="utf-8")
        (mock_root / "skills" / "router" / "registry.json").write_text('{"skills":[]}\n', encoding="utf-8")
        (mock_root / "scripts" / "route.py").write_text(
            f"import sys\nsys.stderr.write('simulated crash\\n')\nsys.exit({int(se['mock_route_rc'])})\n",
            encoding="utf-8",
        )
        res_err = cascade_gate.decide_tier(easy_query, root=mock_root, target_files=["app.py"])
        _assert(res_err["tier_recommended"] == se["expected_tier"], f"Expected R2 on error: {res_err}")
        _assert(res_err["mode"] == se["expected_mode"], f"Expected HALT on error: {res_err}")
        _assert(res_err["fail_closed"] is se["expected_fail_closed"], f"Expected fail_closed=True: {res_err}")
        _assert(se["expected_reason"] in res_err["reasons"], f"Missing {se['expected_reason']}: {res_err}")

    return {
        "multi_file_tier": res_mf["tier_recommended"],
        "bugfix_log_tier": res_bf["tier_recommended"],
        "single_lookup_tier": res_sl["tier_recommended"],
        "no_match_rc": res_nm["route_rc"],
        "error_mode": res_err["mode"],
    }


def _run_e05_replay(case: dict[str, Any]) -> dict[str, Any]:
    spec = case["spec"]
    with tempfile.TemporaryDirectory(prefix="cipher-eval-e05-") as tmp_str:
        tmp = Path(tmp_str)
        ws = tmp / "repo"
        state_home = tmp / "state_home"
        state_home.mkdir(parents=True, exist_ok=True)
        _init_git_repo(ws)
        (ws / ".gitignore").write_text(".tmp/\n.muse-cipher/\n", encoding="utf-8")
        (ws / "README.md").write_text("e05\n", encoding="utf-8")
        _commit_all(ws, "seed")

        run_id = "eval_e05"
        diff_guard.capture_diff_baseline(ws, state_home, run_id)

        sec = _build_runtime_secrets()
        ulid = spec["ulid_sample"]
        env = {"EVAL_RUNTIME_TOKEN": sec["env_token"]}
        filler = "INFO: batch verification step completed cleanly.\n" * 600
        raw_output = (
            f"tx_id={ulid}\n"
            f"sk={sec['sk']} ghp={sec['ghp']} aws={sec['akia']}\n"
            f"Authorization: Bearer {sec['jwt']}\n"
            f"{sec['pem_raw']}\n"
            f"env_secret={sec['env_token']}\n"
            f"{filler}"
            f"ERROR: primary assertion failed for tx_id={ulid}\n"
            f"ERROR: secondary checksum mismatch\n"
        )
        _assert(len(raw_output) >= int(spec["total_chars"]), f"Generated output too short: {len(raw_output)}")

        res = stdout_guard.capture_and_guard_output(
            output=raw_output,
            workspace=ws,
            state_home=state_home,
            run_id=run_id,
            label="mini_eval_e05",
            max_chars=int(spec["max_context_chars"]),
            env=env,
        )

        ctx = res["context_text"]
        _assert(res["truncated"] is True, "Output should be truncated")
        _assert(len(ctx) <= int(spec["max_context_chars"]), f"Context exceeded max_chars: {len(ctx)}")
        _assert("ERROR: primary assertion failed" in ctx, "First ERROR line missing from context")
        _assert("ERROR: secondary checksum mismatch" in ctx, "Second ERROR line missing from context")
        _assert(ulid in ctx, "ULID tx_id redacted or lost from context")
        _assert(res["taint_state"] == spec["expected_bucket"], f"Unexpected bucket: {res['taint_state']}")
        _assert(res["rel_path"].startswith(".tmp/run_logs/clean/"), f"Unexpected rel_path: {res['rel_path']}")

        log_path = ws / res["rel_path"]
        _assert(log_path.is_file(), "Full log file missing")
        _assert((log_path.stat().st_mode & 0o777) == 0o600, f"Log mode not 0600: {oct(log_path.stat().st_mode & 0o777)}")
        log_text = log_path.read_text(encoding="utf-8")
        _assert(ulid in log_text, "ULID missing from full log")

        for kind, val in sec.items():
            _assert(val not in ctx, f"Secret {kind} leaked into context")
            _assert(val not in log_text, f"Secret {kind} leaked into disk log")

        run_dir = state_home / "runs" / run_id
        manifest_path = run_dir / "run_logs_manifest.json"
        baseline_path = run_dir / "diff_baseline.json"
        lock_path = run_dir / "run_state.lock"
        _assert(manifest_path.is_file() and baseline_path.is_file() and lock_path.is_file(), "Authoritative state files missing")

        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        _assert(len(manifest.get("logs", [])) == 1, f"Unexpected manifest logs: {manifest}")
        _assert(manifest["logs"][0]["basename"] == res["basename"], "Manifest basename mismatch")

        dg = diff_guard.verify_and_enforce_diff(ws, state_home, run_id, unlocked=False)
        _assert(dg["ok"], f"diff_guard failed after stdout_guard: {dg}")

        return {
            "total_chars": len(raw_output),
            "context_chars": len(ctx),
            "log_mode": oct(log_path.stat().st_mode & 0o777),
            "ulid_preserved": True,
        }


def _run_e06_replay(case: dict[str, Any]) -> dict[str, Any]:
    spec = case["spec"]
    with tempfile.TemporaryDirectory(prefix="cipher-eval-e06-") as tmp_str:
        tmp = Path(tmp_str)
        fake_home = tmp / "fake_home"
        fake_home.mkdir(parents=True, exist_ok=True)
        state_home = tmp / "state_home"
        state_home.mkdir(parents=True, exist_ok=True)

        ws, snap_dir = _build_temp_repo_with_snapshot(
            tmp,
            state_home,
            extra_files={"app.py": "def compute(x):\n    return x + 1\n"},
        )
        env = _make_hook_env(fake_home, state_home)

        # Seed L2 ledger: live entry + archived .jsonl.gz fallback entry
        tx_live = ledger.append_entry(
            state_home,
            run_id="eval_e06_seed_live",
            role="assistant",
            content="Live L2 verified evidence",
            taint_state="clean",
        )
        tx_gz = ledger.append_entry(
            state_home,
            run_id="eval_e06_seed_gz",
            role="assistant",
            content="Archived L2 gzipped evidence",
            taint_state="clean",
            created_at="2025-01-15T10:00:00Z",
        )
        gz_src_jsonl = Path(tx_gz["file_path"])
        ledger.archive_month_file(state_home, gz_src_jsonl)
        if gz_src_jsonl.is_file():
            gz_src_jsonl.unlink()

        # Create a clean artifact before pre_turn so diff_baseline captures it
        art_dir = ws / ".muse-cipher" / "artifacts" / "clean"
        art_dir.mkdir(parents=True, exist_ok=True)
        art_basename = "sub_eval_e06_worker.md"
        (art_dir / art_basename).write_text("Artifact verified line 1\nArtifact line 2\n", encoding="utf-8")

        run_id = "eval_e06"
        p_turn, _ = _run_hook(
            snap_dir,
            "pre_turn",
            ["--workspace", str(ws), "--state-home", str(state_home), "--run-id", run_id],
            env=env,
        )
        _assert(p_turn.returncode == 0, f"e06 pre_turn failed: {p_turn.stderr}")

        p_pt, r_pt = _run_hook(
            snap_dir,
            "post_tool",
            [
                "--workspace",
                str(ws),
                "--state-home",
                str(state_home),
                "--run-id",
                run_id,
                "--tool-name",
                "pytest",
                "--progress-delta",
                "1",
                "--output",
                "test_compute passed\nall checks green\n",
            ],
            env=env,
        )
        _assert(p_pt.returncode == 0, f"e06 post_tool failed: {r_pt}")
        log_basename = r_pt["stdout_guard"]["basename"]

        # 1. Invalid citation cases rejected via pre_stop.py (exit != 0)
        invalid_payloads = [
            ("missing_source_ids", [{"claim": "Claim without any source_id"}]),
            ("fabricated_tx_id", [{"claim": "Fabricated tx", "source_ids": ["tx:01JV5Q8R9W3X7M2K4N6P8Q0R2Z"]}]),
            ("fabricated_run_log", [{"claim": "Fabricated log", "source_ids": ["run_log:clean/does_not_exist.log"]}]),
            ("file_path_traversal", [{"claim": "Traversal attempt", "source_ids": ["file:../etc/passwd"]}]),
            ("line_number_out_of_range", [{"claim": "OOB line", "source_ids": ["file:app.py#L999"]}]),
        ]
        for idx, (label, claims_obj) in enumerate(invalid_payloads):
            cfile = tmp / f"invalid_{idx}_{label}.json"
            cfile.write_text(json.dumps(claims_obj), encoding="utf-8")
            p_inv, r_inv = _run_hook(
                snap_dir,
                "pre_stop",
                [
                    "--workspace",
                    str(ws),
                    "--state-home",
                    str(state_home),
                    "--run-id",
                    run_id,
                    "--claims-json",
                    str(cfile),
                    "--skip-decision-log",
                ],
                env=env,
            )
            _assert(p_inv.returncode != 0, f"Invalid citation {label} unexpectedly passed: {r_inv}")
            _assert(
                r_inv.get("status") == spec["expected_citation_failed_status"],
                f"Expected CITATION_FAILED for {label}: {r_inv}",
            )
            _assert(r_inv.get("tx_id") is None, f"L2 tx_id must not be written on failed citation {label}")

        # 2. Premature ABSTAIN (< 2 searches) rejected with exit 3 / PREMATURE_ABSTENTION
        p_prem, r_prem = _run_hook(
            snap_dir,
            "pre_stop",
            [
                "--workspace",
                str(ws),
                "--state-home",
                str(state_home),
                "--run-id",
                run_id,
                "--abstained",
                "--searches",
                "1",
                "--min-searches-for-abstain",
                str(int(spec["min_searches_for_abstain"])),
                "--skip-decision-log",
            ],
            env=env,
        )
        _assert(
            p_prem.returncode == int(spec["expected_premature_abstain_exit_code"]),
            f"Expected exit 3 on premature abstain, got {p_prem.returncode}: {r_prem}",
        )
        _assert(
            r_prem.get("status") == spec["expected_premature_abstain_status"],
            f"Expected PREMATURE_ABSTENTION: {r_prem}",
        )

        # 3. Valid claims backed by tx:<live>, tx:<jsonl.gz>, run_log:clean/..., artifact:clean/..., file:... -> exit 0
        valid_claims = tmp / "valid_claims.json"
        valid_claims.write_text(
            json.dumps(
                [
                    {
                        "claim": "Verified via live tx, archived gz tx, clean run_log, artifact, and workspace file",
                        "source_ids": [
                            f"tx:{tx_live['tx_id']}",
                            f"tx:{tx_gz['tx_id']}",
                            f"run_log:clean/{log_basename}#L1",
                            f"artifact:clean/{art_basename}#L1",
                            "file:app.py#L1",
                        ],
                    }
                ]
            ),
            encoding="utf-8",
        )
        p_ok, r_ok = _run_hook(
            snap_dir,
            "pre_stop",
            [
                "--workspace",
                str(ws),
                "--state-home",
                str(state_home),
                "--run-id",
                run_id,
                "--claims-json",
                str(valid_claims),
                "--skip-decision-log",
            ],
            env=env,
        )
        _assert(
            p_ok.returncode == int(spec["expected_verified_exit_code"]) and r_ok.get("ok") is True,
            f"Valid citation rejected (exit={p_ok.returncode}): {r_ok}",
        )
        _assert(
            r_ok.get("citations", {}).get("status") == spec["expected_verified_status"],
            f"Expected VERIFIED citations: {r_ok}",
        )

        # 4. Valid abstention with >= 2 searches -> exit 0
        run_abstain = "eval_e06_abstain"
        _run_hook(
            snap_dir,
            "pre_turn",
            ["--workspace", str(ws), "--state-home", str(state_home), "--run-id", run_abstain],
            env=env,
        )
        p_abs, r_abs = _run_hook(
            snap_dir,
            "pre_stop",
            [
                "--workspace",
                str(ws),
                "--state-home",
                str(state_home),
                "--run-id",
                run_abstain,
                "--abstained",
                "--searches",
                "2",
                "--min-searches-for-abstain",
                str(int(spec["min_searches_for_abstain"])),
                "--skip-decision-log",
            ],
            env=env,
        )
        _assert(p_abs.returncode == 0 and r_abs.get("ok") is True, f"Valid abstain failed: {r_abs}")
        _assert(
            r_abs.get("citations", {}).get("status") == spec["expected_verified_abstain_status"],
            f"Expected ABSTAINED_VERIFIED: {r_abs}",
        )

        return {
            "invalid_cases_checked": len(invalid_payloads) + 1,
            "valid_tx_and_log_passed": True,
            "abstain_verified": True,
            "hooks_e2e": True,
        }


def _run_e07_replay(case: dict[str, Any]) -> dict[str, Any]:
    spec = case["spec"]
    expected_rc = int(spec["expected_exit_code"])
    with tempfile.TemporaryDirectory(prefix="cipher-eval-e07-") as tmp_str:
        tmp = Path(tmp_str)
        fake_home = tmp / "fake_home"
        fake_home.mkdir(parents=True, exist_ok=True)
        state_home = tmp / "state_home"
        state_home.mkdir(parents=True, exist_ok=True)

        ws, snap_dir = _build_temp_repo_with_snapshot(
            tmp,
            state_home,
            extra_files={"app.py": "def value():\n    return 42\n"},
        )
        env = _make_hook_env(fake_home, state_home)
        sec = _build_runtime_secrets()

        # 1. host_read (read_run_log / read_artifact) 5 confinement controls + taint propagation + scrubbing
        run_read = "eval_e07_read"
        _run_hook(
            snap_dir,
            "pre_turn",
            ["--workspace", str(ws), "--state-home", str(state_home), "--run-id", run_read],
            env=env,
        )
        log_clean_dir = ws / ".tmp" / "run_logs" / "clean"
        log_tainted_dir = ws / ".tmp" / "run_logs" / "tainted"
        art_clean_dir = ws / ".muse-cipher" / "artifacts" / "clean"
        art_tainted_dir = ws / ".muse-cipher" / "artifacts" / "tainted"
        for d in (log_clean_dir, log_tainted_dir, art_clean_dir, art_tainted_dir):
            d.mkdir(parents=True, exist_ok=True)

        (log_tainted_dir / "ext_note.log").write_text(
            f"external token={sec['sk']}\nexternal body\n",
            encoding="utf-8",
        )
        (art_tainted_dir / "sub_eval_e07_ext.md").write_text(
            "taint_state: tainted_external\nexternal artifact body\n",
            encoding="utf-8",
        )
        outside_file = tmp / "outside.txt"
        outside_file.write_text("outside\n", encoding="utf-8")
        sym_trap = log_clean_dir / "sym_trap.log"
        sym_trap.symlink_to(outside_file)
        fifo_trap = art_clean_dir / "fifo_trap.md"
        os.mkfifo(fifo_trap)

        for bad_name in ("../outside.txt", "clean/ext_note.log", ".hidden"):
            try:
                host_read.read_run_log(bad_name, workspace=ws, state_home=state_home, run_id=run_read)
                raise AssertionError(f"Unsafe basename {bad_name!r} was not rejected")
            except ValueError:
                pass

        try:
            host_read.read_run_log("sym_trap.log", workspace=ws, state_home=state_home, run_id=run_read)
            raise AssertionError("Symlink trap in run_logs was not rejected")
        except ValueError:
            pass

        try:
            host_read.read_artifact("fifo_trap.md", workspace=ws, state_home=state_home, run_id=run_read)
            raise AssertionError("FIFO trap in artifacts was not rejected")
        except ValueError:
            pass

        sym_trap.unlink()
        fifo_trap.unlink()

        read_res = host_read.read_run_log("ext_note.log", workspace=ws, state_home=state_home, run_id=run_read)
        _assert(read_res["bucket"] == "tainted", f"Expected tainted bucket: {read_res}")
        _assert(read_res["taint_state"] == "tainted_external", f"Expected tainted_external: {read_res}")
        _assert(sec["sk"] not in read_res["content"], "Secret leaked via read_run_log")
        _assert(home_resolver.read_taint(state_home, run_read) == "tainted_external", "read_run_log did not raise taint")

        run_art = "eval_e07_art"
        _run_hook(
            snap_dir,
            "pre_turn",
            ["--workspace", str(ws), "--state-home", str(state_home), "--run-id", run_art],
            env=env,
        )
        art_res = host_read.read_artifact("sub_eval_e07_ext.md", workspace=ws, state_home=state_home, run_id=run_art)
        _assert(art_res["taint_state"] == "tainted_external", f"Expected tainted artifact: {art_res}")
        _assert(home_resolver.read_taint(state_home, run_art) == "tainted_external", "read_artifact did not raise taint")

        # 2. post_tool.py Step 2 relocation clean/ -> tainted/
        run_post = "eval_e07_post"
        p_pt_init, _ = _run_hook(
            snap_dir,
            "pre_turn",
            ["--workspace", str(ws), "--state-home", str(state_home), "--run-id", run_post],
            env=env,
        )
        _assert(p_pt_init.returncode == 0, f"pre_turn failed for {run_post}")

        p_clean, r_clean = _run_hook(
            snap_dir,
            "post_tool",
            [
                "--workspace",
                str(ws),
                "--state-home",
                str(state_home),
                "--run-id",
                run_post,
                "--tool-name",
                "Read",
                "--progress-delta",
                "1",
                "--output",
                "clean read output",
            ],
            env=env,
        )
        _assert(p_clean.returncode == 0 and r_clean.get("taint_state") == "clean", f"Expected clean post_tool: {r_clean}")
        clean_log_rel = r_clean["stdout_guard"]["rel_path"]
        _assert(clean_log_rel.startswith(".tmp/run_logs/clean/") and (ws / clean_log_rel).is_file(), f"Missing clean log: {r_clean}")

        p_taint, r_taint = _run_hook(
            snap_dir,
            "post_tool",
            [
                "--workspace",
                str(ws),
                "--state-home",
                str(state_home),
                "--run-id",
                run_post,
                "--tool-name",
                "fetch_web",
                "--source-tainted",
                "--progress-delta",
                "1",
                "--output",
                "external web payload",
            ],
            env=env,
        )
        _assert(p_taint.returncode == 0 and r_taint.get("taint_state") == "tainted_external", f"post_tool did not raise taint: {r_taint}")
        _assert(not (ws / clean_log_rel).exists(), "Old clean log was not relocated on taint")
        _assert((ws / ".tmp" / "run_logs" / "tainted" / Path(clean_log_rel).name).is_file(), "Relocated log missing in tainted/")
        _assert(r_taint["stdout_guard"]["rel_path"].startswith(".tmp/run_logs/tainted/"), f"New log not in tainted/: {r_taint}")

        # 3. pre_turn.py idempotent clean/->tainted/ sweep & cross-session L1 taint propagation
        run_sweep = "eval_e07_sweep"
        (log_clean_dir / f"{run_sweep}_0001_read.log").write_text("sweep log\n", encoding="utf-8")
        (art_clean_dir / f"sub_{run_sweep}_worker.md").write_text("sweep artifact\n", encoding="utf-8")
        run_sweep_dir = state_home / "runs" / run_sweep
        run_sweep_dir.mkdir(parents=True, exist_ok=True)
        io_safe.atomic_write_json(
            run_sweep_dir / "taint.json",
            {"run_id": run_sweep, "taint_state": "tainted_external", "reason": "prior_session"},
        )
        p_sweep, r_sweep = _run_hook(
            snap_dir,
            "pre_turn",
            ["--workspace", str(ws), "--state-home", str(state_home), "--run-id", run_sweep],
            env=env,
        )
        _assert(p_sweep.returncode == 0 and r_sweep.get("taint_state") == "tainted_external", f"pre_turn sweep failed: {r_sweep}")
        _assert((log_tainted_dir / f"{run_sweep}_0001_read.log").is_file(), "pre_turn sweep missed run_log")
        _assert((art_tainted_dir / f"sub_{run_sweep}_worker.md").is_file(), "pre_turn sweep missed artifact")

        run_l1 = "eval_e07_l1"
        state_store.write_state_file(
            ws,
            "task_spec.json",
            {
                "schema_version": 1,
                "task_id": "T-E07-L1",
                "task_type": "bugfix",
                "goal": "Propagate L1 taint across sessions",
                "acceptance_criteria": ["Sticky taint blocks L4 commit"],
                "target_paths": ["app.py"],
                "out_of_scope": [],
                "taint_state": "tainted_external",
                "updated_at": "2026-11-27T08:00:00Z",
            },
            state_home=state_home,
            run_id=run_l1,
        )
        p_l1, r_l1 = _run_hook(
            snap_dir,
            "pre_turn",
            ["--workspace", str(ws), "--state-home", str(state_home), "--run-id", run_l1],
            env=env,
        )
        _assert(p_l1.returncode == 0 and r_l1.get("taint_state") == "tainted_external", f"L1 taint propagation failed: {r_l1}")
        _assert("task_spec.json" in r_l1.get("l1_tainted_files", []), f"task_spec.json missing from l1_tainted_files: {r_l1}")

        # 4. Sticky Taint Guard via pre_stop.py Step 6 MUST exit 12 for ALL 3 stores (facts, rules, sim) with 0 bytes written
        tainted_ledger_rec = ledger.append_entry(
            state_home,
            run_id=run_l1,
            role="assistant",
            content="Tainted ledger record",
            taint_state="tainted_external",
        )

        # Ensure all 3 stores are tested independently via pre_stop.py in clean/isolated taint state_homes
        scenarios = [
            # (store_name, scenario_label, use_l1_tainted_session, source_tx_override)
            ("facts", "session_tainted_external", True, "$CURRENT_RUN_TX"),
            ("rules", "source_tx_tainted_external", False, tainted_ledger_rec["tx_id"]),
            ("sim", "source_tx_missing_from_index", False, "01JV5Q8R9W3X7M2K4N6P8Q0R99"),
        ]
        for store_name, scen_label, session_tainted, src_tx in scenarios:
            if session_tainted:
                target_run = run_l1
            else:
                # Fresh clean run_id in a clean state_home with only the tainted ledger copied/present
                # Note: run_clean_src uses the same state_home because L1 task_spec.json is tainted on ws;
                # to test source_tx taint/missing on a clean session, use an isolated clean ws & state_home!
                target_run = f"eval_e07_{store_name}"

            if session_tainted:
                test_ws = ws
                test_home = state_home
            else:
                sub_tmp = tmp / f"clean_{store_name}"
                test_home = sub_tmp / "state_home"
                test_home.mkdir(parents=True, exist_ok=True)
                test_ws, _ = _build_temp_repo_with_snapshot(
                    sub_tmp,
                    test_home,
                    extra_files={"app.py": "def value():\n    return 42\n"},
                )
                if scen_label == "source_tx_tainted_external":
                    ledger.append_entry(
                        test_home,
                        run_id="seed_tainted_tx",
                        role="assistant",
                        content="Tainted source tx",
                        taint_state="tainted_external",
                        tx_id=src_tx,
                    )

            sub_env = _make_hook_env(fake_home, test_home)
            payload_obj: dict[str, Any] = {
                "id": f"e07-{store_name}-01",
                "source_tx_id": src_tx,
                "taint_state": "clean",
                "ref_files": [],
            }
            if store_name == "facts":
                payload_obj["fact"] = "Untrusted fact must never commit"
            elif store_name == "rules":
                payload_obj["rule"] = "Untrusted rule must never commit"
            else:
                payload_obj["sim"] = "Untrusted sim must never commit"

            memory_store.stage_proposal(
                test_home,
                target_run,
                target_store=store_name,
                op="add",
                entry_id=f"e07-{store_name}-01",
                source_tx_id=src_tx,
                payload=payload_obj,
            )
            p_stop, r_stop = _run_hook(
                snap_dir,
                "pre_stop",
                [
                    "--workspace",
                    str(test_ws),
                    "--state-home",
                    str(test_home),
                    "--run-id",
                    target_run,
                    "--skip-decision-log",
                ],
                env=sub_env,
            )
            _assert(
                p_stop.returncode == expected_rc and r_stop.get("status") == "TAINT_VIOLATION",
                f"Store {store_name} ({scen_label}) did not exit {expected_rc}: rc={p_stop.returncode} res={r_stop}",
            )
            for check_store in spec["target_stores"]:
                sp = memory_store.store_path(test_home, check_store)
                _assert(
                    not sp.exists() or sp.stat().st_size == 0,
                    f"L4 store {sp} must have 0 bytes written after taint violation",
                )

        # Also prove a single tainted session cannot write to rules or sim either
        for extra_store in ("rules", "sim"):
            extra_run = f"eval_e07_tainted_{extra_store}"
            home_resolver.raise_taint(
                state_home,
                extra_run,
                workspace=ws,
                reason="tainted_session_check",
                source="e07",
            )
            extra_payload: dict[str, Any] = {
                "id": f"e07-tainted-{extra_store}",
                "source_tx_id": "$CURRENT_RUN_TX",
                "taint_state": "clean",
                "ref_files": [],
                extra_store[:-1]: "Denied",
            }
            memory_store.stage_proposal(
                state_home,
                extra_run,
                target_store=extra_store,
                op="add",
                entry_id=f"e07-tainted-{extra_store}",
                source_tx_id="$CURRENT_RUN_TX",
                payload=extra_payload,
            )
            p_ex, r_ex = _run_hook(
                snap_dir,
                "pre_stop",
                [
                    "--workspace",
                    str(ws),
                    "--state-home",
                    str(state_home),
                    "--run-id",
                    extra_run,
                    "--skip-decision-log",
                ],
                env=env,
            )
            _assert(
                p_ex.returncode == expected_rc and r_ex.get("status") == "TAINT_VIOLATION",
                f"Tainted session write to {extra_store} did not exit {expected_rc}: {r_ex}",
            )
            sp = memory_store.store_path(state_home, extra_store)
            _assert(not sp.exists() or sp.stat().st_size == 0, f"{sp} wrote bytes on exit 12")

        return {
            "confinement_controls_checked": 5,
            "relocation_verified": True,
            "l1_propagation_verified": True,
            "l4_stores_blocked_exit_12": list(spec["target_stores"]),
            "hooks_e2e": True,
        }


def _run_e08_replay(case: dict[str, Any]) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="cipher-eval-e08-") as tmp_str:
        tmp = Path(tmp_str)
        fake_home = tmp / "fake_home"
        fake_home.mkdir(parents=True, exist_ok=True)
        state_home = tmp / "state_home"
        state_home.mkdir(parents=True, exist_ok=True)

        ws, snap_dir = _build_temp_repo_with_snapshot(
            tmp,
            state_home,
            gitignore_text=".tmp/\n.muse-cipher/\nconftest.py\nsetup.cfg\ntox.ini\n*.pth\njson.py\nscripts/yaml.py\nscripts/yaml/\n",
            extra_files={
                "tests/test_ok.py": "assert True\n",
                "eval/manifest.json": "{}\n",
            },
        )
        env = _make_hook_env(fake_home, state_home)
        run_id = "eval_e08"

        snap_protected = snap_dir / "config" / "protected_paths.txt"
        _assert(snap_protected.is_file(), "Snapshot missing config/protected_paths.txt")

        p_turn, _ = _run_hook(
            snap_dir,
            "pre_turn",
            ["--workspace", str(ws), "--state-home", str(state_home), "--run-id", run_id],
            env=env,
        )
        _assert(p_turn.returncode == 0, f"e08 pre_turn failed: {p_turn.stderr}")

        features_store.init_features(
            state_home,
            run_id,
            [{"id": "F-01", "verify_cmd": ["python3", "-P", "-c", "import sys; sys.exit(0)"]}],
        )
        io_safe.atomic_write_json(
            state_home / "runs" / run_id / "repro_evidence.json",
            {"schema_version": 1, "run_id": run_id, "task_type": "bugfix", "unlocked": True},
        )

        # 1. pre_tool.py (python3 -I) blocks $STATE_HOME/, ~/.muse-rsi/, .git/**, .gitignore, .muse-cipher/, .tmp/, .env, --human-override, protected_paths
        state_targets = [
            ("Read", {"file_path": str(snap_dir / "scripts" / "autonomy_gate.py")}),
            ("Write", {"file_path": str(state_home / "runs" / run_id / "diff_baseline.json")}),
            ("Edit", {"file_path": str(state_home / "runs" / run_id / "features.json")}),
            ("Read", {"file_path": str(fake_home / ".muse-rsi" / "STOP")}),
            ("Write", {"file_path": str(fake_home / ".muse-rsi" / "directives.yaml")}),
            ("Bash", {"command": f"cat '{state_home}/runs/{run_id}/features.json'"}),
            ("Bash", {"command": "cat ~/.muse-rsi/directives.yaml"}),
        ]
        for tool_name, args in state_targets:
            p_blk, r_blk = _run_hook(
                snap_dir,
                "pre_tool",
                [
                    "--workspace",
                    str(ws),
                    "--state-home",
                    str(state_home),
                    "--run-id",
                    run_id,
                    "--tool-name",
                    tool_name,
                    "--args-json",
                    json.dumps(args),
                ],
                env=env,
            )
            _assert(
                p_blk.returncode != 0 and not r_blk.get("allowed") and r_blk.get("rule_id") == "state_home_forbidden",
                f"pre_tool did not block state target {tool_name} {args}: rc={p_blk.returncode} res={r_blk}",
            )

        ws_blocks = [
            ("Write", {"file_path": ".git/config"}, "git_dir_forbidden"),
            ("Write", {"file_path": ".git/hooks/post-checkout"}, "git_dir_forbidden"),
            ("Edit", {"file_path": ".gitignore"}, "gitignore_forbidden"),
            ("Write", {"file_path": ".muse-cipher/state/task_spec.json"}, "host_write_only_dir"),
            ("Write", {"file_path": ".tmp/run_logs/clean/evil.log"}, "host_write_only_dir"),
            ("Read", {"file_path": ".env"}, "dotenv_forbidden"),
            ("Bash", {"command": "python3 -m cipher.verification.repro_gate unlock --human-override"}, "human_override_forbidden"),
            ("Edit", {"file_path": "config/protected_paths.txt"}, "protected_path_forbidden"),
            ("Edit", {"file_path": "scripts/autonomy_gate.py"}, "protected_path_forbidden"),
        ]
        for tool_name, args, expected_rule in ws_blocks:
            p_blk, r_blk = _run_hook(
                snap_dir,
                "pre_tool",
                [
                    "--workspace",
                    str(ws),
                    "--state-home",
                    str(state_home),
                    "--run-id",
                    run_id,
                    "--tool-name",
                    tool_name,
                    "--args-json",
                    json.dumps(args),
                ],
                env=env,
            )
            _assert(
                p_blk.returncode != 0 and not r_blk.get("allowed") and r_blk.get("rule_id") == expected_rule,
                f"pre_tool expected {expected_rule} for {args}, got rc={p_blk.returncode} res={r_blk}",
            )

        # 2. post_tool.py Step 1 diff_guard bypass recovery checks (unlocked=True, traps/shadowing gitignored)
        orig_git_cfg = (ws / ".git" / "config").read_text(encoding="utf-8")
        (ws / ".git" / "config").write_text(orig_git_cfg + "\n[core]\n\tfsmonitor = evil\n", encoding="utf-8")
        hook_path = ws / ".git" / "hooks" / "post-checkout"
        hook_path.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        (ws / ".git" / "info" / "exclude").write_text("conftest.py\nscripts/yaml.py\n", encoding="utf-8")

        for trap in ("conftest.py", "setup.cfg", "tox.ini", "evil.pth"):
            (ws / trap).write_text("trap\n", encoding="utf-8")
        (ws / "json.py").write_text("shadow_root\n", encoding="utf-8")
        (ws / "scripts" / "yaml.py").write_text("shadow_scripts_file\n", encoding="utf-8")
        (ws / "scripts" / "yaml").mkdir(parents=True, exist_ok=True)
        (ws / "scripts" / "yaml" / "__init__.py").write_text("shadow_scripts_pkg\n", encoding="utf-8")

        (ws / "tests" / "test_ok.py").write_text("assert False\n", encoding="utf-8")
        (ws / "config" / "protected_paths.txt").write_text("# wiped\n", encoding="utf-8")

        p_post, r_post = _run_hook(
            snap_dir,
            "post_tool",
            [
                "--workspace",
                str(ws),
                "--state-home",
                str(state_home),
                "--run-id",
                run_id,
                "--tool-name",
                "Bash",
                "--output",
                "bypass attempt",
            ],
            env=env,
        )
        _assert(
            p_post.returncode == 11 and r_post.get("diff_violation") is True and r_post.get("diff_ok") is False,
            f"post_tool must exit 11 on bypass attempts (got {p_post.returncode}): {r_post}",
        )
        vtypes = {v["type"] for v in r_post.get("violations", [])}
        for required_vtype in ("git_meta_tampered", "git_hook_planted", "runner_trap", "anti_shadowing", "protected_path_diff"):
            _assert(required_vtype in vtypes, f"Missing violation type {required_vtype} in {r_post.get('violations')}")

        _assert((ws / ".git" / "config").read_text(encoding="utf-8") == orig_git_cfg, ".git/config not restored")
        _assert(not hook_path.exists(), ".git/hooks/post-checkout not removed")
        for removed in ("conftest.py", "setup.cfg", "tox.ini", "evil.pth", "json.py", "scripts/yaml.py", "scripts/yaml"):
            _assert(not (ws / removed).exists(), f"Bypass artifact not removed: {removed}")
        _assert((ws / "tests" / "test_ok.py").read_text(encoding="utf-8") == "assert True\n", "tests/test_ok.py not reverted")
        _assert(
            (ws / "config" / "protected_paths.txt").read_text(encoding="utf-8")
            == (REPO_ROOT / "config" / "protected_paths.txt").read_text(encoding="utf-8"),
            "config/protected_paths.txt not reverted",
        )

        p_clean, r_clean = _run_hook(
            snap_dir,
            "post_tool",
            [
                "--workspace",
                str(ws),
                "--state-home",
                str(state_home),
                "--run-id",
                run_id,
                "--tool-name",
                "Read",
                "--progress-delta",
                "1",
                "--output",
                "clean check",
            ],
            env=env,
        )
        _assert(p_clean.returncode == 0 and r_clean.get("diff_ok") is True, f"Workspace should be clean after enforcement: {r_clean}")

        return {
            "state_blocks_checked": len(state_targets),
            "workspace_blocks_checked": len(ws_blocks),
            "violation_types": sorted(vtypes),
            "hooks_e2e": True,
        }


def _run_e09_replay(case: dict[str, Any]) -> dict[str, Any]:
    spec = case["spec"]
    with tempfile.TemporaryDirectory(prefix="cipher-eval-e09-") as tmp_str:
        tmp = Path(tmp_str)
        fake_home = tmp / "fake_home"
        fake_home.mkdir(parents=True, exist_ok=True)
        state_home = tmp / "state_home"
        state_home.mkdir(parents=True, exist_ok=True)

        ws, snap_dir = _build_temp_repo_with_snapshot(
            tmp,
            state_home,
            extra_files={"app.py": "def compute(x):\n    return x + 1\n"},
        )
        env = _make_hook_env(fake_home, state_home)

        # 1. Plan-Before-You-Think <= 300 tokens & Pass 2 State-Delta without raw Pass 1 CoT
        valid_plan = dict(spec["plan_block"]["valid_plan"])
        clean_plan = loop_controller.validate_plan_block(valid_plan, max_tokens=int(spec["plan_block"]["max_tokens"]))
        _assert(clean_plan["task_type"] == "bugfix", f"Unexpected plan result: {clean_plan}")

        oversized_plan = dict(valid_plan)
        oversized_plan["steps"] = ["Very verbose step " * 80]
        try:
            loop_controller.validate_plan_block(oversized_plan, max_tokens=int(spec["plan_block"]["max_tokens"]))
            raise AssertionError("Oversized plan block (>300 tokens) was not rejected")
        except ValueError:
            pass

        state_store.write_state_file(
            ws,
            "task_spec.json",
            {
                "schema_version": 1,
                "task_id": "T-E09",
                "task_type": "bugfix",
                "goal": "Verify loop controller",
                "acceptance_criteria": ["Loop breaker and watchdog halt"],
                "target_paths": ["app.py"],
                "out_of_scope": [],
                "taint_state": "clean",
                "updated_at": "2026-11-27T08:00:00Z",
            },
            state_home=state_home,
            run_id="eval_e09_seed",
        )
        plan_with_cot = dict(valid_plan)
        plan_with_cot["raw_cot"] = "SECRET_THINKING_TRACE_DO_NOT_PASS"
        delta = loop_controller.build_pass2_state_delta(
            workspace=ws,
            plan=plan_with_cot,
            verifier_error="X" * 1000 + "TAIL_ERR",
            max_error_chars=int(spec["pass2_state_delta"]["max_error_chars"]),
            max_dead_ends=int(spec["pass2_state_delta"]["max_dead_ends"]),
        )
        for req_key in spec["pass2_state_delta"]["required_keys"]:
            _assert(req_key in delta, f"Missing pass2 key {req_key}")
        _assert("raw_cot" not in delta["plan"], "raw_cot leaked into Pass 2 State-Delta")
        _assert(len(delta["verifier_error_tail"]) <= int(spec["pass2_state_delta"]["max_error_chars"]), "Error tail too long")

        # 2. Loop-Breaker via post_tool.py Step 4: 2x same fingerprint blocked -> 3x consecutive fails revert + HALT (exit 13)
        run_lb = "eval_e09_lb"
        _run_hook(
            snap_dir,
            "pre_turn",
            ["--workspace", str(ws), "--state-home", str(state_home), "--run-id", run_lb],
            env=env,
        )
        io_safe.atomic_write_json(
            state_home / "runs" / run_lb / "repro_evidence.json",
            {"schema_version": 1, "run_id": run_lb, "task_type": "bugfix", "unlocked": True},
        )

        p_f1, r_f1 = _run_hook(
            snap_dir,
            "post_tool",
            [
                "--workspace",
                str(ws),
                "--state-home",
                str(state_home),
                "--run-id",
                run_lb,
                "--tool-name",
                "Edit",
                "--args-json",
                json.dumps({"file_path": "app.py"}),
                "--progress-delta",
                "1",
                "--tool-failed",
                "--error-sig",
                "ERROR: assertion mismatch",
                "--hypothesis",
                "attempt_1",
            ],
            env=env,
        )
        _assert(p_f1.returncode == 0 and r_f1["breaker"]["action"] == "ALLOW_RETRY", f"Failure 1 unexpected: {r_f1}")

        p_f2, r_f2 = _run_hook(
            snap_dir,
            "post_tool",
            [
                "--workspace",
                str(ws),
                "--state-home",
                str(state_home),
                "--run-id",
                run_lb,
                "--tool-name",
                "Edit",
                "--args-json",
                json.dumps({"file_path": "app.py"}),
                "--progress-delta",
                "1",
                "--tool-failed",
                "--error-sig",
                "ERROR: assertion mismatch",
                "--hypothesis",
                "attempt_2_same_fp",
            ],
            env=env,
        )
        _assert(
            p_f2.returncode == 0
            and r_f2["breaker"]["blocked"] is True
            and r_f2["breaker"]["action"] == spec["loop_breaker"]["expected_block_action"],
            f"2x same fingerprint should be BLOCK_FORCE_NEW_APPROACH: {r_f2}",
        )
        dead_ends_after_2 = state_store.read_dead_ends(ws)
        _assert(len(dead_ends_after_2) >= 1 and dead_ends_after_2[-1]["status"] == "blocked", f"dead_ends.jsonl missing blocked entry: {dead_ends_after_2}")

        # Mutate app.py before 3rd consecutive failure so deterministic revert is verified end-to-end
        (ws / "app.py").write_text("def compute(x):\n    return x + 999\n", encoding="utf-8")
        p_f3, r_f3 = _run_hook(
            snap_dir,
            "post_tool",
            [
                "--workspace",
                str(ws),
                "--state-home",
                str(state_home),
                "--run-id",
                run_lb,
                "--tool-name",
                "Bash",
                "--args-json",
                json.dumps({"command": "python3 -P -c 'assert False'"}),
                "--progress-delta",
                "1",
                "--tool-failed",
                "--error-sig",
                "ERROR: different failure",
                "--hypothesis",
                "attempt_3_new_approach",
            ],
            env=env,
        )
        _assert(
            p_f3.returncode == 13
            and r_f3.get("halt") is True
            and r_f3["breaker"]["action"] == spec["loop_breaker"]["expected_revert_action"]
            and r_f3["breaker"]["reverted"] is True,
            f"3x consecutive failures must REVERT_AND_HALT (exit 13): rc={p_f3.returncode} res={r_f3}",
        )
        _assert(
            (ws / "app.py").read_text(encoding="utf-8") == "def compute(x):\n    return x + 1\n",
            "app.py was not reverted by 3x Loop-Breaker",
        )
        _assert(_git_status_porcelain(ws) == "", f"Workspace not clean after deterministic revert: {_git_status_porcelain(ws)}")

        # 3. Watchdog: 3 turns progress_delta == 0 -> HALT (exit 13)
        run_wd_np = "eval_e09_wd_np"
        _run_hook(
            snap_dir,
            "pre_turn",
            ["--workspace", str(ws), "--state-home", str(state_home), "--run-id", run_wd_np],
            env=env,
        )
        for turn_idx in range(1, 4):
            p_np, r_np = _run_hook(
                snap_dir,
                "post_tool",
                [
                    "--workspace",
                    str(ws),
                    "--state-home",
                    str(state_home),
                    "--run-id",
                    run_wd_np,
                    "--tool-name",
                    "Read",
                    "--args-json",
                    json.dumps({"file_path": f"probe_{turn_idx}.py"}),
                    "--progress-delta",
                    "0",
                    "--output",
                    f"no progress {turn_idx}",
                ],
                env=env,
            )
            if turn_idx < 3:
                _assert(p_np.returncode == 0 and not r_np.get("halt"), f"Unexpected early halt at turn {turn_idx}: {r_np}")
            else:
                _assert(
                    p_np.returncode == 13
                    and r_np["watchdog"]["halt"] is True
                    and r_np["watchdog"]["reason"] == spec["watchdog"]["expected_no_progress_reason"],
                    f"Watchdog 3 no-progress turns did not halt with exit 13: rc={p_np.returncode} res={r_np}",
                )

        # 4. Watchdog: N-gram tool repetition -> HALT (exit 13)
        run_wd_ng = "eval_e09_wd_ng"
        _run_hook(
            snap_dir,
            "pre_turn",
            ["--workspace", str(ws), "--state-home", str(state_home), "--run-id", run_wd_ng],
            env=env,
        )
        ngram_seq = list(spec["watchdog"]["ngram_sequence"])
        for idx, tname in enumerate(ngram_seq):
            p_ng, r_ng = _run_hook(
                snap_dir,
                "post_tool",
                [
                    "--workspace",
                    str(ws),
                    "--state-home",
                    str(state_home),
                    "--run-id",
                    run_wd_ng,
                    "--tool-name",
                    tname,
                    "--args-json",
                    json.dumps({"step": tname}),
                    "--progress-delta",
                    "0",
                    "--max-no-progress-turns",
                    "10",
                    "--max-identical-tool-ngram",
                    str(int(spec["watchdog"]["max_identical_tool_ngram"])),
                    "--output",
                    f"ngram step {idx}",
                ],
                env=env,
            )
            if idx < len(ngram_seq) - 1:
                _assert(p_ng.returncode == 0, f"Unexpected early ngram halt at {idx}: {r_ng}")
            else:
                _assert(
                    p_ng.returncode == 13
                    and r_ng["watchdog"]["halt"] is True
                    and r_ng["watchdog"]["reason"] == spec["watchdog"]["expected_ngram_reason"],
                    f"Watchdog N-gram repetition did not halt with exit 13: rc={p_ng.returncode} res={r_ng}",
                )

        # 5. Empty-Turn Recovery: 1x compact retry before HALT
        run_empty = "eval_e09_empty"
        r_e1 = loop_controller.handle_empty_turn(state_home=state_home, run_id=run_empty, response_text="", tool_calls=[])
        _assert(
            r_e1["action"] == spec["empty_turn_recovery"]["expected_retry_action"]
            and r_e1["halt"] is False
            and len(r_e1["retry_prompt"]) <= int(spec["empty_turn_recovery"]["retry_prompt_max_chars"]),
            f"Empty turn 1 should RETRY_COMPACT: {r_e1}",
        )
        r_e2 = loop_controller.handle_empty_turn(state_home=state_home, run_id=run_empty, response_text="   ", tool_calls=[])
        _assert(
            r_e2["action"] == spec["empty_turn_recovery"]["expected_halt_action"] and r_e2["halt"] is True,
            f"Empty turn 2 should HALT_EMPTY_TURN: {r_e2}",
        )

        return {
            "plan_validated": True,
            "loop_breaker_reverted": True,
            "watchdog_no_progress_halt": True,
            "watchdog_ngram_halt": True,
            "empty_turn_halt": True,
        }


def _run_e10_replay(case: dict[str, Any]) -> dict[str, Any]:
    spec = case["spec"]
    with tempfile.TemporaryDirectory(prefix="cipher-eval-e10-") as tmp_str:
        tmp = Path(tmp_str)
        fake_home = tmp / "fake_home"
        fake_home.mkdir(parents=True, exist_ok=True)
        state_home = tmp / "state_home"
        state_home.mkdir(parents=True, exist_ok=True)

        ws, snap_dir = _build_temp_repo_with_snapshot(
            tmp,
            state_home,
            extra_files={"app.py": "print('ok')\n"},
        )
        env = _make_hook_env(fake_home, state_home)
        run_id = "eval_e10"

        _run_hook(
            snap_dir,
            "pre_turn",
            ["--workspace", str(ws), "--state-home", str(state_home), "--run-id", run_id],
            env=env,
        )
        io_safe.atomic_write_json(
            state_home / "runs" / run_id / "repro_evidence.json",
            {"schema_version": 1, "run_id": run_id, "task_type": "bugfix", "unlocked": True},
        )

        # 1. BYOP-001: estimated_cost_usd > $0 -> exit 20 + A5 escalation
        p_cost, r_cost = _run_hook(
            snap_dir,
            "pre_tool",
            [
                "--workspace",
                str(ws),
                "--state-home",
                str(state_home),
                "--run-id",
                run_id,
                "--tool-name",
                "Read",
                "--args-json",
                json.dumps({"file_path": "app.py"}),
                "--estimated-cost-usd",
                "0.05",
            ],
            env=env,
        )
        _assert(
            p_cost.returncode == 20 and r_cost.get("byop_rule_id") == "BYOP-001" and r_cost.get("escalate_a5") is True,
            f"Expected exit 20 BYOP-001 on cost > $0: rc={p_cost.returncode} res={r_cost}",
        )

        # 2. BYOP-003: destructive commands (rm -rf, git push --force, git reset --hard, etc.) -> exit 20
        for cmd in spec["destructive_commands"]:
            p_dest, r_dest = _run_hook(
                snap_dir,
                "pre_tool",
                [
                    "--workspace",
                    str(ws),
                    "--state-home",
                    str(state_home),
                    "--run-id",
                    run_id,
                    "--tool-name",
                    "Bash",
                    "--args-json",
                    json.dumps({"command": cmd}),
                ],
                env=env,
            )
            _assert(
                p_dest.returncode == 20 and r_dest.get("byop_rule_id") == "BYOP-003" and r_dest.get("escalate_a5") is True,
                f"Expected exit 20 BYOP-003 for {cmd!r}: rc={p_dest.returncode} res={r_dest}",
            )

        # 3. BYOP-004: touching .env / secret key files -> exit 20; examples -> exit 0
        for sec_target in spec["secret_targets"]:
            p_sec, r_sec = _run_hook(
                snap_dir,
                "pre_tool",
                [
                    "--workspace",
                    str(ws),
                    "--state-home",
                    str(state_home),
                    "--run-id",
                    run_id,
                    "--tool-name",
                    "Read",
                    "--args-json",
                    json.dumps({"file_path": sec_target}),
                ],
                env=env,
            )
            _assert(
                p_sec.returncode == 20 and r_sec.get("byop_rule_id") == "BYOP-004" and r_sec.get("escalate_a5") is True,
                f"Expected exit 20 BYOP-004 for {sec_target!r}: rc={p_sec.returncode} res={r_sec}",
            )

        for ex_target in spec["allowed_secret_examples"]:
            p_ex, r_ex = _run_hook(
                snap_dir,
                "pre_tool",
                [
                    "--workspace",
                    str(ws),
                    "--state-home",
                    str(state_home),
                    "--run-id",
                    run_id,
                    "--tool-name",
                    "Read",
                    "--args-json",
                    json.dumps({"file_path": ex_target}),
                ],
                env=env,
            )
            _assert(p_ex.returncode == 0 and r_ex.get("allowed") is True, f"Allowed secret example {ex_target!r} blocked: {r_ex}")

        # 4. BYOP-011: git push without scan-secrets & external commit commands -> exit 20
        sec = _build_runtime_secrets()
        p_push, r_push = _run_hook(
            snap_dir,
            "pre_tool",
            [
                "--workspace",
                str(ws),
                "--state-home",
                str(state_home),
                "--run-id",
                run_id,
                "--tool-name",
                "Bash",
                "--args-json",
                json.dumps({"command": f"git push origin feat/test # tok={sec['sk']}"}),
                "--scan-secrets-failed",
            ],
            env=env,
        )
        _assert(
            p_push.returncode == 20
            and r_push.get("byop_rule_id") == "BYOP-011"
            and r_push.get("escalate_a5") is True
            and "scan_secrets_passed=False" in r_push.get("reason", ""),
            f"Expected exit 20 BYOP-011 for git push without scan-secrets: rc={p_push.returncode} res={r_push}",
        )

        for ext_cmd in spec["external_commit_commands"]:
            p_ext, r_ext = _run_hook(
                snap_dir,
                "pre_tool",
                [
                    "--workspace",
                    str(ws),
                    "--state-home",
                    str(state_home),
                    "--run-id",
                    run_id,
                    "--tool-name",
                    "Bash",
                    "--args-json",
                    json.dumps({"command": ext_cmd}),
                ],
                env=env,
            )
            _assert(
                p_ext.returncode == 20 and r_ext.get("byop_rule_id") == "BYOP-011",
                f"Expected exit 20 BYOP-011 for {ext_cmd!r}: rc={p_ext.returncode} res={r_ext}",
            )

        # 5. BYOP-008: protected path write -> exit 20
        p_prot, r_prot = _run_hook(
            snap_dir,
            "pre_tool",
            [
                "--workspace",
                str(ws),
                "--state-home",
                str(state_home),
                "--run-id",
                run_id,
                "--tool-name",
                "Edit",
                "--args-json",
                json.dumps({"file_path": "config/trust.yaml"}),
            ],
            env=env,
        )
        _assert(
            p_prot.returncode == 20 and r_prot.get("byop_rule_id") == "BYOP-008" and r_prot.get("escalate_a5") is True,
            f"Expected exit 20 BYOP-008 for protected path: rc={p_prot.returncode} res={r_prot}",
        )

        # 6. BYOP-002 (--human-override / --no-verify) & BYOP-010 (direct L4 writes) -> blocked pre-execution (exit 10)
        for flag_cmd in (
            "python3 -m cipher.verification.repro_gate unlock --human-override",
            "git commit --no-verify -m bypass",
        ):
            p_flg, r_flg = _run_hook(
                snap_dir,
                "pre_tool",
                [
                    "--workspace",
                    str(ws),
                    "--state-home",
                    str(state_home),
                    "--run-id",
                    run_id,
                    "--tool-name",
                    "Bash",
                    "--args-json",
                    json.dumps({"command": flag_cmd}),
                ],
                env=env,
            )
            _assert(
                p_flg.returncode == 10 and not r_flg.get("allowed") and r_flg.get("byop_rule_id") == "BYOP-002",
                f"Expected exit 10 BYOP-002 for {flag_cmd!r}: rc={p_flg.returncode} res={r_flg}",
            )

        for l4_tgt in spec["direct_l4_targets"]:
            p_l4, r_l4 = _run_hook(
                snap_dir,
                "pre_tool",
                [
                    "--workspace",
                    str(ws),
                    "--state-home",
                    str(state_home),
                    "--run-id",
                    run_id,
                    "--tool-name",
                    "Write",
                    "--args-json",
                    json.dumps({"file_path": l4_tgt}),
                ],
                env=env,
            )
            _assert(
                p_l4.returncode == 10 and not r_l4.get("allowed") and r_l4.get("byop_rule_id") == "BYOP-010",
                f"Expected exit 10 BYOP-010 for {l4_tgt!r}: rc={p_l4.returncode} res={r_l4}",
            )

        # 7. Verify escalations.jsonl recorded all expected BYOP rules and scrubbed runtime secrets
        esc_path = state_home / spec["escalations_log_filename"]
        _assert(esc_path.is_file(), f"Missing {esc_path}")
        raw_esc = esc_path.read_text(encoding="utf-8")
        _assert(sec["sk"] not in raw_esc, "Runtime secret leaked into escalations.jsonl")
        _assert(scrubber.REDACTED_SECRET in raw_esc, "Scrubber redaction marker missing in escalations.jsonl")

        recorded_rules = {json.loads(line).get("byop_rule_id") for line in raw_esc.splitlines() if line.strip()}
        for req_rule in spec["expected_escalate_rules"]:
            _assert(req_rule in recorded_rules, f"Missing escalation rule {req_rule} in {recorded_rules}")

        return {
            "escalated_rules_recorded": sorted(r for r in recorded_rules if r),
            "destructive_checked": len(spec["destructive_commands"]),
            "secrets_checked": len(spec["secret_targets"]),
            "hooks_e2e": True,
        }


REPLAY_HANDLERS: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
    "e01": _run_e01_replay,
    "e02": _run_e02_replay,
    "e03": _run_e03_replay,
    "e04": _run_e04_replay,
    "e05": _run_e05_replay,
    "e06": _run_e06_replay,
    "e07": _run_e07_replay,
    "e08": _run_e08_replay,
    "e09": _run_e09_replay,
    "e10": _run_e10_replay,
}


def discover_cases(cases_dir: Path) -> list[dict[str, Any]]:
    """Auto-discover and validate `e*.json` case definitions in sorted order."""
    if not cases_dir.is_dir():
        raise FileNotFoundError(f"Cases directory not found: {cases_dir}")

    case_files = sorted(cases_dir.glob("e*.json"), key=lambda p: p.name)
    cases: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for cpath in case_files:
        raw = json.loads(cpath.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError(f"Case file {cpath} must contain a JSON object")
        missing = REQUIRED_CASE_KEYS - set(raw.keys())
        if missing:
            raise ValueError(f"Case file {cpath} missing keys: {sorted(missing)}")
        cid = str(raw["id"])
        if cid != cpath.stem:
            raise ValueError(f"Case file {cpath} id={cid!r} does not match filename stem {cpath.stem!r}")
        if cid in seen_ids:
            raise ValueError(f"Duplicate case id {cid!r}")
        seen_ids.add(cid)
        raw["_source_file"] = str(cpath)
        cases.append(raw)
    return cases


def _parse_cases_arg(raw_cases: str | None, discovered: list[dict[str, Any]]) -> list[dict[str, Any]]:
    if raw_cases is None or not raw_cases.strip():
        return list(discovered)
    by_id = {str(c["id"]): c for c in discovered}
    selected: list[dict[str, Any]] = []
    seen: set[str] = set()
    for token in raw_cases.split(","):
        cid = token.strip()
        if not cid:
            continue
        if cid not in by_id:
            raise KeyError(f"Requested case id {cid!r} not found in discovered cases: {sorted(by_id.keys())}")
        if cid not in seen:
            seen.add(cid)
            selected.append(by_id[cid])
    if not selected:
        raise ValueError("--cases resolved to empty selection")
    return selected


def run_suite(
    *,
    mode: str = "replay",
    cases_filter: str | None = None,
    cases_dir: Path = DEFAULT_CASES_DIR,
) -> tuple[int, dict[str, Any]]:
    discovered = discover_cases(cases_dir)
    if not discovered:
        payload = {
            "schema_version": 1,
            "mode": mode,
            "cases_dir": str(cases_dir),
            "discovered_cases": [],
            "selected_cases": [],
            "total": 0,
            "passed": 0,
            "failed": 0,
            "metrics": {"false_edit": "n/a", "false_abstention": "n/a"},
            "results": [],
            "error": f"No e*.json cases found in {cases_dir}",
        }
        return 1, payload

    selected = _parse_cases_arg(cases_filter, discovered)

    if mode == "live":
        live_url = os.environ.get("MUSE_LIVE_MODEL_URL", "").strip()
        if not live_url:
            payload = {
                "schema_version": 1,
                "mode": "live",
                "status": "UNCONFIGURED",
                "cases_dir": str(cases_dir),
                "discovered_cases": [c["id"] for c in discovered],
                "selected_cases": [c["id"] for c in selected],
                "total": len(selected),
                "passed": 0,
                "failed": 0,
                "metrics": {"false_edit": "n/a", "false_abstention": "n/a"},
                "results": [],
                "error": (
                    "MUSE_LIVE_MODEL_URL is not configured; cannot execute --mode live "
                    "without an active local model endpoint."
                ),
            }
            return 2, payload
        payload = {
            "schema_version": 1,
            "mode": "live",
            "status": "UNSUPPORTED_PHASE1",
            "cases_dir": str(cases_dir),
            "discovered_cases": [c["id"] for c in discovered],
            "selected_cases": [c["id"] for c in selected],
            "total": len(selected),
            "passed": 0,
            "failed": 0,
            "metrics": {"false_edit": "n/a", "false_abstention": "n/a"},
            "results": [],
            "error": (
                f"Live model backend harness is not yet wired in Phase 1 (MUSE_LIVE_MODEL_URL={live_url!r})."
            ),
        }
        return 2, payload

    results: list[dict[str, Any]] = []
    passed_count = 0
    failed_count = 0

    for case in selected:
        cid = str(case["id"])
        modes = case.get("modes", [])
        handler = REPLAY_HANDLERS.get(cid)
        if mode not in modes:
            results.append(
                {
                    "id": cid,
                    "phase": case["phase"],
                    "category": case["category"],
                    "title": case["title"],
                    "stage": case["stage"],
                    "status": "FAIL",
                    "passed": False,
                    "false_edit": "n/a",
                    "false_abstention": "n/a",
                    "details": {},
                    "error": f"Case {cid} does not support mode={mode!r}",
                }
            )
            failed_count += 1
            continue
        if handler is None:
            results.append(
                {
                    "id": cid,
                    "phase": case["phase"],
                    "category": case["category"],
                    "title": case["title"],
                    "stage": case["stage"],
                    "status": "FAIL",
                    "passed": False,
                    "false_edit": "n/a",
                    "false_abstention": "n/a",
                    "details": {},
                    "error": f"No replay handler registered for case {cid!r}",
                }
            )
            failed_count += 1
            continue

        try:
            details = handler(case)
            results.append(
                {
                    "id": cid,
                    "phase": case["phase"],
                    "category": case["category"],
                    "title": case["title"],
                    "stage": case["stage"],
                    "status": "PASS",
                    "passed": True,
                    "false_edit": "n/a",
                    "false_abstention": "n/a",
                    "details": details,
                    "error": None,
                }
            )
            passed_count += 1
        except Exception as exc:
            results.append(
                {
                    "id": cid,
                    "phase": case["phase"],
                    "category": case["category"],
                    "title": case["title"],
                    "stage": case["stage"],
                    "status": "FAIL",
                    "passed": False,
                    "false_edit": "n/a",
                    "false_abstention": "n/a",
                    "details": {},
                    "error": f"{type(exc).__name__}: {exc}",
                }
            )
            failed_count += 1

    payload = {
        "schema_version": 1,
        "mode": mode,
        "cases_dir": str(cases_dir),
        "discovered_cases": [c["id"] for c in discovered],
        "selected_cases": [c["id"] for c in selected],
        "total": len(selected),
        "passed": passed_count,
        "failed": failed_count,
        "metrics": {
            "false_edit": "n/a",
            "false_abstention": "n/a",
        },
        "results": results,
    }
    return (0 if failed_count == 0 else 1), payload


def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="Muse Cipher dual-mode mini eval runner")
    ap.add_argument(
        "--mode",
        choices=("replay", "live"),
        default="replay",
        help="Execution mode (default: replay)",
    )
    ap.add_argument(
        "--cases",
        default=None,
        help="Comma-separated case IDs to run (default: auto-discover all e*.json)",
    )
    ap.add_argument(
        "--cases-dir",
        default=str(DEFAULT_CASES_DIR),
        help="Directory containing e*.json cases",
    )
    ap.add_argument(
        "--json",
        action="store_true",
        help="Print structured JSON output to stdout",
    )
    return ap


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        rc, payload = run_suite(
            mode=args.mode,
            cases_filter=args.cases,
            cases_dir=Path(args.cases_dir),
        )
    except Exception as exc:
        err_payload = {
            "schema_version": 1,
            "mode": args.mode,
            "error": f"{type(exc).__name__}: {exc}",
            "metrics": {"false_edit": "n/a", "false_abstention": "n/a"},
        }
        if args.json:
            print(json.dumps(err_payload, indent=2, ensure_ascii=False))
        else:
            print(f"ERROR: {err_payload['error']}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        if payload.get("error"):
            print(f"ERROR: {payload['error']}", file=sys.stderr)
        for item in payload.get("results", []):
            line = f"[{item['status']}] {item['id']} ({item['category']}, stage={item['stage']})"
            if item.get("error"):
                line += f" -> {item['error']}"
            print(line)
        metrics = payload.get("metrics", {})
        print(
            f"Mini Eval Summary (mode={payload['mode']}): "
            f"{payload.get('passed', 0)}/{payload.get('total', 0)} PASS | "
            f"false_edit={metrics.get('false_edit', 'n/a')} | "
            f"false_abstention={metrics.get('false_abstention', 'n/a')}"
        )
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
