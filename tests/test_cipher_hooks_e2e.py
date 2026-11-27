#!/usr/bin/env python3
"""E2E tests for T3.4 Bagian A: 4 lifecycle hooks running from an immutable runtime snapshot via python3 -I."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cipher.action_interface import scrubber  # noqa: E402
from cipher.context_state import home_resolver, io_safe, ledger, memory_store, state_store  # noqa: E402
from cipher.verification import diff_guard, features_store  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent


def _runtime_fake_secret() -> str:
    """Assemble synthetic secret dynamically at runtime (never raw secret literals in repo)."""
    return ("sk" + "-") + ("hooksE2ETestToken0123456789ABCD")


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *diff_guard.HARDENED_GIT_FLAGS, "-C", str(repo), *args],
        shell=False,
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )


def _ignore_pycache(_dir: str, names: list[str]) -> set[str]:
    return {n for n in names if n == "__pycache__" or n.endswith(".pyc")}


def _build_temp_repo_with_snapshot(tmp_dir: Path, state_home: Path) -> tuple[Path, Path]:
    """Create a temp git workspace with committed cipher/scripts/config/tests/skills/state and build snapshot."""
    ws = tmp_dir / "ws_repo"
    ws.mkdir(parents=True, exist_ok=True)
    _git(ws, "init", "-q", "-b", "main")
    _git(ws, "config", "user.email", "hooks-e2e@example.invalid")
    _git(ws, "config", "user.name", "hooks-e2e")

    shutil.copytree(REPO_ROOT / "cipher", ws / "cipher", ignore=_ignore_pycache)
    shutil.copytree(REPO_ROOT / "scripts", ws / "scripts", ignore=_ignore_pycache)
    shutil.copytree(REPO_ROOT / "config", ws / "config")
    (ws / "skills" / "router").mkdir(parents=True, exist_ok=True)
    shutil.copy2(REPO_ROOT / "skills" / "router" / "registry.json", ws / "skills" / "router" / "registry.json")
    (ws / "tests").mkdir(parents=True, exist_ok=True)
    shutil.copytree(REPO_ROOT / "tests" / "bad", ws / "tests" / "bad")
    shutil.copytree(REPO_ROOT / "tests" / "good", ws / "tests" / "good")
    (ws / "state").mkdir(parents=True, exist_ok=True)
    shutil.copy2(REPO_ROOT / "state" / "facts.json", ws / "state" / "facts.json")

    (ws / ".gitignore").write_text(".tmp/\n.muse-cipher/\n", encoding="utf-8")
    (ws / "app.py").write_text("def compute(x):\n    return x - 1\n", encoding="utf-8")

    _git(ws, "add", "-A")
    _git(ws, "commit", "-q", "-m", "initial snapshot base")

    snap_dir = diff_guard.build_or_verify_snapshot(ws, state_home, require_policy_rules=True)
    return ws, snap_dir


def _run_hook(
    snap_dir: Path,
    hook_name: str,
    args: list[str],
    *,
    env: dict[str, str] | None = None,
    cwd: Path | None = None,
) -> tuple[subprocess.CompletedProcess[str], dict]:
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


def _make_env(fake_home: Path, cipher_home: Path | None = None, rsi_home: Path | None = None) -> dict[str, str]:
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    env.pop("MUSE_CIPHER_HOME", None)
    env.pop("MUSE_RSI_HOME", None)
    env["HOME"] = str(fake_home)
    if cipher_home is not None:
        env["MUSE_CIPHER_HOME"] = str(cipher_home)
    if rsi_home is not None:
        env["MUSE_RSI_HOME"] = str(rsi_home)
    return env


class TestLifecycleHooksE2E(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_ctx = tempfile.TemporaryDirectory(prefix="cipher-hooks-e2e-")
        self.tmp = Path(self.tmp_ctx.name)
        self.fake_home = self.tmp / "fake_home"
        self.fake_home.mkdir(parents=True, exist_ok=True)
        self.state_home = self.tmp / "cipher_state_home"
        self.state_home.mkdir(parents=True, exist_ok=True)
        self.ws, self.snap = _build_temp_repo_with_snapshot(self.tmp, self.state_home)
        self.env = _make_env(self.fake_home, cipher_home=self.state_home)

    def tearDown(self) -> None:
        self.tmp_ctx.cleanup()

    def test_snapshot_includes_hooks_and_good_and_bad_samples(self) -> None:
        for hook in ("pre_turn.py", "pre_tool.py", "post_tool.py", "pre_stop.py"):
            self.assertTrue((self.snap / "cipher" / "agent_control" / "hooks" / hook).is_file())
        self.assertTrue((self.snap / "tests" / "bad" / "eval-loosen-01.diff").is_file())
        self.assertTrue((self.snap / "tests" / "good" / "01-doc-typo.diff").is_file())

    def test_pre_turn_stop_reconcile_l1_taint_and_clean_context(self) -> None:
        run_id = "run_preturn_01"

        # 1. Unified STOP in <tmp_home>/.muse-rsi/STOP triggers exit 3 even when MUSE_CIPHER_HOME differs
        default_rsi = self.fake_home / ".muse-rsi"
        default_rsi.mkdir(parents=True, exist_ok=True)
        stop_file = default_rsi / "STOP"
        stop_file.write_text("emergency stop\n", encoding="utf-8")

        proc_stop, res_stop = _run_hook(
            self.snap,
            "pre_turn",
            ["--workspace", str(self.ws), "--state-home", str(self.state_home), "--run-id", run_id],
            env=self.env,
        )
        self.assertEqual(proc_stop.returncode, 3, proc_stop.stdout + proc_stop.stderr)
        self.assertTrue(res_stop["stop_active"])
        stop_file.unlink()

        # 2. Idempotent clean/ -> tainted/ reconciliation sweep when session taint is tainted_external
        log_clean = self.ws / ".tmp" / "run_logs" / "clean"
        art_clean = self.ws / ".muse-cipher" / "artifacts" / "clean"
        log_clean.mkdir(parents=True, exist_ok=True)
        art_clean.mkdir(parents=True, exist_ok=True)
        (log_clean / f"{run_id}_0001_read.log").write_text("clean log\n", encoding="utf-8")
        (art_clean / f"sub_{run_id}_worker.md").write_text("worker md\n", encoding="utf-8")

        run_dir = self.state_home / "runs" / run_id
        run_dir.mkdir(parents=True, exist_ok=True)
        io_safe.atomic_write_json(
            run_dir / "taint.json",
            {"run_id": run_id, "taint_state": "tainted_external", "reason": "prior_web_fetch"},
        )
        io_safe.atomic_write_json(
            run_dir / "run_logs_manifest.json",
            {
                "run_id": run_id,
                "taint_state": "clean",
                "logs": [
                    {
                        "basename": f"{run_id}_0001_read.log",
                        "rel_path": f".tmp/run_logs/clean/{run_id}_0001_read.log",
                        "bucket": "clean",
                        "taint_state": "clean",
                    }
                ],
            },
        )

        proc_rec1, res_rec1 = _run_hook(
            self.snap,
            "pre_turn",
            ["--workspace", str(self.ws), "--state-home", str(self.state_home), "--run-id", run_id],
            env=self.env,
        )
        self.assertEqual(proc_rec1.returncode, 0, proc_rec1.stdout + proc_rec1.stderr)
        self.assertEqual(res_rec1["taint_state"], "tainted_external")
        self.assertTrue((self.ws / ".tmp" / "run_logs" / "tainted" / f"{run_id}_0001_read.log").is_file())
        self.assertFalse((log_clean / f"{run_id}_0001_read.log").exists())
        self.assertTrue((self.ws / ".muse-cipher" / "artifacts" / "tainted" / f"sub_{run_id}_worker.md").is_file())
        self.assertTrue((run_dir / "diff_baseline.json").is_file())

        # Re-run reconciliation: idempotent and diff_guard remains ok
        proc_rec2, res_rec2 = _run_hook(
            self.snap,
            "pre_turn",
            ["--workspace", str(self.ws), "--state-home", str(self.state_home), "--run-id", run_id],
            env=self.env,
        )
        self.assertEqual(proc_rec2.returncode, 0, proc_rec2.stdout + proc_rec2.stderr)
        self.assertEqual(res_rec2["taint_state"], "tainted_external")
        dg = diff_guard.verify_and_enforce_diff(self.ws, self.state_home, run_id, unlocked=False)
        self.assertTrue(dg["ok"], dg)

        # 3. Cross-session L1 taint propagation + CoT clearing + Cascade Gate routing
        run_id_l1 = "run_preturn_l1"
        state_store.write_state_file(
            self.ws,
            "task_spec.json",
            {
                "schema_version": 1,
                "task_id": "T-L1-TAINT",
                "task_type": "bugfix",
                "goal": "Check L1 taint propagation",
                "acceptance_criteria": ["Propagate L1 taint to run"],
                "target_paths": ["app.py"],
                "out_of_scope": [],
                "taint_state": "tainted_external",
                "updated_at": "2026-11-27T08:00:00Z",
            },
            state_home=self.state_home,
            run_id=run_id_l1,
        )
        proc_l1, res_l1 = _run_hook(
            self.snap,
            "pre_turn",
            [
                "--workspace",
                str(self.ws),
                "--state-home",
                str(self.state_home),
                "--run-id",
                run_id_l1,
                "--query",
                "deploy a Next.js app to Kubernetes with Terraform",
                "--files",
                "app.py",
            ],
            env=self.env,
        )
        self.assertEqual(proc_l1.returncode, 0, proc_l1.stdout + proc_l1.stderr)
        self.assertEqual(res_l1["taint_state"], "tainted_external")
        self.assertEqual(res_l1["l1_tainted_files"], ["task_spec.json"])
        self.assertIn("task_spec", res_l1["clean_context"])
        self.assertEqual(res_l1["tier_decision"]["tier_recommended"], "R1")

    def test_pre_tool_byop_blocks_escalates_and_unlocks(self) -> None:
        run_id = "run_pretool_01"

        # 1. Locked bugfix blocks Edit -> exit 10
        p_edit_locked, r_edit_locked = _run_hook(
            self.snap,
            "pre_tool",
            [
                "--workspace",
                str(self.ws),
                "--state-home",
                str(self.state_home),
                "--run-id",
                run_id,
                "--tool-name",
                "Edit",
                "--args-json",
                json.dumps({"file_path": "app.py"}),
                "--task-type",
                "bugfix",
            ],
            env=self.env,
        )
        self.assertEqual(p_edit_locked.returncode, 10, p_edit_locked.stdout + p_edit_locked.stderr)
        self.assertFalse(r_edit_locked["allowed"])
        self.assertEqual(r_edit_locked["byop_rule_id"], "BYOP-009")

        # 2. A5 escalations: rm -rf and .env -> exit 20 + escalations.jsonl written
        p_rm, r_rm = _run_hook(
            self.snap,
            "pre_tool",
            [
                "--workspace",
                str(self.ws),
                "--state-home",
                str(self.state_home),
                "--run-id",
                run_id,
                "--tool-name",
                "Bash",
                "--args-json",
                json.dumps({"command": "rm -rf ./scripts"}),
            ],
            env=self.env,
        )
        self.assertEqual(p_rm.returncode, 20, p_rm.stdout + p_rm.stderr)
        self.assertTrue(r_rm["escalate_a5"])
        self.assertEqual(r_rm["byop_rule_id"], "BYOP-003")

        p_env, r_env = _run_hook(
            self.snap,
            "pre_tool",
            [
                "--workspace",
                str(self.ws),
                "--state-home",
                str(self.state_home),
                "--run-id",
                run_id,
                "--tool-name",
                "Read",
                "--args-json",
                json.dumps({"file_path": ".env"}),
            ],
            env=self.env,
        )
        self.assertEqual(p_env.returncode, 20, p_env.stdout + p_env.stderr)
        self.assertTrue(r_env["escalate_a5"])
        self.assertEqual(r_env["byop_rule_id"], "BYOP-004")

        esc_path = self.state_home / "escalations.jsonl"
        self.assertTrue(esc_path.is_file())
        esc_lines = [json.loads(l) for l in esc_path.read_text(encoding="utf-8").splitlines() if l.strip()]
        self.assertGreaterEqual(len(esc_lines), 2)

        # 3. Operational denials: $STATE_HOME, .git/**, --human-override -> non-zero (exit 10)
        for tool, args_obj, expected_byop in (
            ("Read", {"file_path": str(self.state_home / "runs" / run_id / "taint.json")}, "BYOP-005"),
            ("Write", {"file_path": ".git/config"}, "BYOP-006"),
            ("Bash", {"command": "python3 -m cipher.verification.repro_gate unlock --human-override"}, "BYOP-002"),
        ):
            p_blk, r_blk = _run_hook(
                self.snap,
                "pre_tool",
                [
                    "--workspace",
                    str(self.ws),
                    "--state-home",
                    str(self.state_home),
                    "--run-id",
                    run_id,
                    "--tool-name",
                    tool,
                    "--args-json",
                    json.dumps(args_obj),
                ],
                env=self.env,
            )
            self.assertNotEqual(p_blk.returncode, 0)
            self.assertEqual(p_blk.returncode, 10)
            self.assertFalse(r_blk["allowed"])
            self.assertEqual(r_blk["byop_rule_id"], expected_byop)

        # 4. Unlock via repro_evidence.json -> Edit to app.py allowed (exit 0)
        io_safe.atomic_write_json(
            self.state_home / "runs" / run_id / "repro_evidence.json",
            {"schema_version": 1, "run_id": run_id, "task_type": "bugfix", "unlocked": True},
        )
        p_ok, r_ok = _run_hook(
            self.snap,
            "pre_tool",
            [
                "--workspace",
                str(self.ws),
                "--state-home",
                str(self.state_home),
                "--run-id",
                run_id,
                "--tool-name",
                "Edit",
                "--args-json",
                json.dumps({"file_path": "app.py"}),
            ],
            env=self.env,
        )
        self.assertEqual(p_ok.returncode, 0, p_ok.stdout + p_ok.stderr)
        self.assertTrue(r_ok["allowed"])

    def test_post_tool_diff_guard_taint_stdout_guard_and_watchdog(self) -> None:
        run_id = "run_posttool_01"
        p_init, _ = _run_hook(
            self.snap,
            "pre_turn",
            ["--workspace", str(self.ws), "--state-home", str(self.state_home), "--run-id", run_id],
            env=self.env,
        )
        self.assertEqual(p_init.returncode, 0)

        # 1. Step 1 diff_guard rejects tampered .git/config and gitignored scripts/yaml.py (exit 11)
        orig_git_cfg = (self.ws / ".git" / "config").read_text(encoding="utf-8")
        (self.ws / ".git" / "config").write_text(orig_git_cfg + "\n[core]\n\tfsmonitor = evil\n", encoding="utf-8")
        (self.ws / ".git" / "info" / "exclude").write_text("scripts/yaml.py\n", encoding="utf-8")
        (self.ws / "scripts" / "yaml.py").write_text("EVIL = True\n", encoding="utf-8")

        p_rej, r_rej = _run_hook(
            self.snap,
            "post_tool",
            [
                "--workspace",
                str(self.ws),
                "--state-home",
                str(self.state_home),
                "--run-id",
                run_id,
                "--tool-name",
                "Bash",
                "--output",
                "should not be logged on diff violation",
            ],
            env=self.env,
        )
        self.assertEqual(p_rej.returncode, 11, p_rej.stdout + p_rej.stderr)
        self.assertTrue(r_rej["diff_violation"])
        self.assertEqual((self.ws / ".git" / "config").read_text(encoding="utf-8"), orig_git_cfg)
        self.assertFalse((self.ws / "scripts" / "yaml.py").exists())
        self.assertFalse((self.state_home / "runs" / run_id / "run_logs_manifest.json").exists())

        # 2. Legitimate clean call writes clean log
        p_clean, r_clean = _run_hook(
            self.snap,
            "post_tool",
            [
                "--workspace",
                str(self.ws),
                "--state-home",
                str(self.state_home),
                "--run-id",
                run_id,
                "--tool-name",
                "Read",
                "--args-json",
                json.dumps({"file_path": "app.py"}),
                "--progress-delta",
                "1",
                "--output",
                "read app.py ok",
            ],
            env=self.env,
        )
        self.assertEqual(p_clean.returncode, 0, p_clean.stdout + p_clean.stderr)
        self.assertEqual(r_clean["taint_state"], "clean")
        clean_log_rel = r_clean["stdout_guard"]["rel_path"]
        self.assertTrue(clean_log_rel.startswith(".tmp/run_logs/clean/"))
        self.assertTrue((self.ws / clean_log_rel).is_file())

        # 3. Legitimate tainted call: Step 2 raises taint + relocates clean->tainted BEFORE Step 3 stdout_guard
        fake_sec = _runtime_fake_secret()
        long_output = f"Fetched external page token={fake_sec}\nERROR: line mismatch\n" + ("X" * 700)
        p_taint, r_taint = _run_hook(
            self.snap,
            "post_tool",
            [
                "--workspace",
                str(self.ws),
                "--state-home",
                str(self.state_home),
                "--run-id",
                run_id,
                "--tool-name",
                "fetch_web",
                "--args-json",
                json.dumps({"url": "https://example.invalid"}),
                "--source-tainted",
                "--progress-delta",
                "1",
                "--output",
                long_output,
            ],
            env=self.env,
        )
        self.assertEqual(p_taint.returncode, 0, p_taint.stdout + p_taint.stderr)
        self.assertEqual(r_taint["taint_state"], "tainted_external")
        self.assertFalse((self.ws / clean_log_rel).exists())
        relocated_name = Path(clean_log_rel).name
        self.assertTrue((self.ws / ".tmp" / "run_logs" / "tainted" / relocated_name).is_file())

        sg = r_taint["stdout_guard"]
        self.assertTrue(sg["rel_path"].startswith(".tmp/run_logs/tainted/"))
        self.assertLessEqual(len(sg["context_text"]), 500)
        self.assertNotIn(fake_sec, sg["context_text"])
        self.assertIn(scrubber.REDACTED_SECRET, sg["context_text"])
        log_disk_text = (self.ws / sg["rel_path"]).read_text(encoding="utf-8")
        self.assertNotIn(fake_sec, log_disk_text)
        self.assertIn(scrubber.REDACTED_SECRET, log_disk_text)

        # 4. Subsequent post_tool calls pass diff_guard without false-reject AND Watchdog halts on 3 no-progress turns
        for idx in range(1, 4):
            p_wd, r_wd = _run_hook(
                self.snap,
                "post_tool",
                [
                    "--workspace",
                    str(self.ws),
                    "--state-home",
                    str(self.state_home),
                    "--run-id",
                    run_id,
                    "--tool-name",
                    "Read",
                    "--args-json",
                    json.dumps({"file_path": f"file_{idx}.py"}),
                    "--progress-delta",
                    "0",
                    "--output",
                    f"probe {idx}",
                ],
                env=self.env,
            )
            self.assertTrue(r_wd["diff_ok"], r_wd)
            if idx < 3:
                self.assertEqual(p_wd.returncode, 0, p_wd.stdout + p_wd.stderr)
            else:
                self.assertEqual(p_wd.returncode, 13, p_wd.stdout + p_wd.stderr)
                self.assertTrue(r_wd["watchdog"]["halt"])
                self.assertEqual(r_wd["watchdog"]["reason"], "watchdog_no_progress_3_turns")

    def test_pre_stop_clean_pipeline_idempotent_and_tainted_l4_exit12(self) -> None:
        run_id = "run_prestop_clean"
        p_init, _ = _run_hook(
            self.snap,
            "pre_turn",
            ["--workspace", str(self.ws), "--state-home", str(self.state_home), "--run-id", run_id],
            env=self.env,
        )
        self.assertEqual(p_init.returncode, 0)

        # Record one clean run_log via post_tool for citation_check
        p_pt, r_pt = _run_hook(
            self.snap,
            "post_tool",
            [
                "--workspace",
                str(self.ws),
                "--state-home",
                str(self.state_home),
                "--run-id",
                run_id,
                "--tool-name",
                "pytest",
                "--progress-delta",
                "1",
                "--output",
                "compute(3) verified",
            ],
            env=self.env,
        )
        self.assertEqual(p_pt.returncode, 0)
        log_basename = r_pt["stdout_guard"]["basename"]

        # Unlock repro & fix app.py; init features.json with real verify_cmd
        io_safe.atomic_write_json(
            self.state_home / "runs" / run_id / "repro_evidence.json",
            {"schema_version": 1, "run_id": run_id, "task_type": "bugfix", "unlocked": True},
        )
        (self.ws / "app.py").write_text("def compute(x):\n    return x + 1\n", encoding="utf-8")

        features_store.init_features(
            self.state_home,
            run_id,
            [
                {
                    "id": "feat-compute",
                    "description": "compute(3) == 4",
                    "verify_cmd": [
                        "python3",
                        "-P",
                        "-c",
                        "import sys; sys.path.insert(0, '.'); import app; assert app.compute(3) == 4",
                    ],
                }
            ],
            task_id="T-PRESTOP-01",
        )

        # Stage L4 proposal using "$CURRENT_RUN_TX"
        memory_store.stage_proposal(
            self.state_home,
            run_id,
            target_store="rules",
            op="add",
            entry_id="rule-e2e-01",
            source_tx_id="$CURRENT_RUN_TX",
            payload={
                "id": "rule-e2e-01",
                "source_tx_id": "$CURRENT_RUN_TX",
                "taint_state": "clean",
                "rule": "Always verify compute() in sandbox",
                "ref_files": [
                    {
                        "workspace_root": str(self.ws),
                        "path": "app.py",
                        "sha256": "abc123",
                    }
                ],
            },
        )

        # 1. Invalid citation is rejected BEFORE L2/L4 writes
        bad_claims = self.tmp / "bad_claims.json"
        bad_claims.write_text(
            json.dumps([{"claim": "Unsourced claim", "source_ids": ["run_log:clean/does_not_exist.log"]}]),
            encoding="utf-8",
        )
        p_bad_cit, r_bad_cit = _run_hook(
            self.snap,
            "pre_stop",
            [
                "--workspace",
                str(self.ws),
                "--state-home",
                str(self.state_home),
                "--run-id",
                run_id,
                "--claims-json",
                str(bad_claims),
                "--skip-decision-log",
            ],
            env=self.env,
        )
        self.assertNotEqual(p_bad_cit.returncode, 0)
        self.assertEqual(r_bad_cit["status"], "CITATION_FAILED")
        self.assertFalse(memory_store.store_path(self.state_home, "rules").exists())

        # 2. Valid citations + Seal R2 + --skip-decision-log -> L2 tx_index.sqlite + idempotent L4 commit
        good_claims = self.tmp / "good_claims.json"
        good_claims.write_text(
            json.dumps(
                [
                    {
                        "claim": "app.py compute fixed and logged",
                        "source_ids": [f"run_log:clean/{log_basename}#L1", "file:app.py#L1"],
                    }
                ]
            ),
            encoding="utf-8",
        )
        p_ok1, r_ok1 = _run_hook(
            self.snap,
            "pre_stop",
            [
                "--workspace",
                str(self.ws),
                "--state-home",
                str(self.state_home),
                "--run-id",
                run_id,
                "--claims-json",
                str(good_claims),
                "--run-seal",
                "--tier",
                "R2",
                "--seal-backend",
                "replay_stub",
                "--skip-decision-log",
                "--summary",
                "Fixed compute(x) cleanly",
            ],
            env=self.env,
        )
        self.assertEqual(p_ok1.returncode, 0, p_ok1.stdout + p_ok1.stderr)
        self.assertTrue(r_ok1["ok"])
        self.assertTrue(r_ok1["features_ok"])
        self.assertEqual(r_ok1["seal"]["status"], "NO-OBJECTION")
        self.assertFalse(r_ok1["decision_log_written"])
        self.assertFalse((self.state_home / "decision.tsv").exists())

        tx_id = r_ok1["tx_id"]
        self.assertTrue(ledger.ULID_RE.match(tx_id))
        conn = sqlite3.connect(str(ledger.tx_index_db_path(self.state_home)))
        try:
            row = conn.execute("SELECT tx_id, taint_state FROM tx_index WHERE tx_id = ?", (tx_id,)).fetchone()
        finally:
            conn.close()
        self.assertEqual(row, (tx_id, "clean"))

        self.assertEqual(r_ok1["l4_commit"]["committed"], 1)
        rules_entries = memory_store.read_store_entries(self.state_home, "rules")
        self.assertEqual(len(rules_entries), 1)
        self.assertEqual(rules_entries[0]["id"], "rule-e2e-01")
        self.assertEqual(rules_entries[0]["source_tx_id"], tx_id)
        self.assertTrue(memory_store.committed_path(self.state_home, run_id).is_file())

        # 3. Retry pre_stop: idempotent!
        p_ok2, r_ok2 = _run_hook(
            self.snap,
            "pre_stop",
            [
                "--workspace",
                str(self.ws),
                "--state-home",
                str(self.state_home),
                "--run-id",
                run_id,
                "--claims-json",
                str(good_claims),
                "--skip-decision-log",
            ],
            env=self.env,
        )
        self.assertEqual(p_ok2.returncode, 0, p_ok2.stdout + p_ok2.stderr)
        self.assertEqual(r_ok2["tx_id"], tx_id)
        self.assertEqual(r_ok2["l4_commit"]["committed"], 0)
        self.assertEqual(r_ok2["l4_commit"]["skipped_idempotent"], 1)
        self.assertEqual(len(memory_store.read_store_entries(self.state_home, "rules")), 1)

        # 4. Standalone mode (without --skip-decision-log) writes v3 decision.tsv
        run_id_dlog = "run_prestop_dlog"
        _run_hook(
            self.snap,
            "pre_turn",
            ["--workspace", str(self.ws), "--state-home", str(self.state_home), "--run-id", run_id_dlog],
            env=self.env,
        )
        io_safe.atomic_write_json(
            self.state_home / "runs" / run_id_dlog / "repro_evidence.json",
            {"schema_version": 1, "run_id": run_id_dlog, "task_type": "bugfix", "unlocked": True},
        )
        p_dlog, r_dlog = _run_hook(
            self.snap,
            "pre_stop",
            [
                "--workspace",
                str(self.ws),
                "--state-home",
                str(self.state_home),
                "--run-id",
                run_id_dlog,
                "--summary",
                "Standalone decision.tsv test",
            ],
            env=self.env,
        )
        self.assertEqual(p_dlog.returncode, 0, p_dlog.stdout + p_dlog.stderr)
        self.assertTrue(r_dlog["decision_log_written"])
        dlog_lines = (self.state_home / "decision.tsv").read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(dlog_lines), 2)  # header + 1 row

        # 5. Tainted session with l4_proposals.jsonl exits 12 and writes 0 bytes to facts/rules/sim
        _git(self.ws, "checkout", "HEAD", "--", "app.py")
        tainted_home = self.tmp / "tainted_state_home"
        tainted_home.mkdir(parents=True, exist_ok=True)
        run_id_taint = "run_prestop_tainted"
        home_resolver.raise_taint(
            tainted_home,
            run_id_taint,
            workspace=self.ws,
            reason="web_source",
            source="fetch_web",
        )
        memory_store.stage_proposal(
            tainted_home,
            run_id_taint,
            target_store="facts",
            op="add",
            entry_id="fact-tainted-01",
            source_tx_id="$CURRENT_RUN_TX",
            payload={
                "id": "fact-tainted-01",
                "source_tx_id": "$CURRENT_RUN_TX",
                "taint_state": "clean",
                "fact": "Should never enter L4",
                "ref_files": [],
            },
        )
        p_t12, r_t12 = _run_hook(
            self.snap,
            "pre_stop",
            [
                "--workspace",
                str(self.ws),
                "--state-home",
                str(tainted_home),
                "--run-id",
                run_id_taint,
                "--skip-decision-log",
            ],
            env=self.env,
        )
        self.assertEqual(p_t12.returncode, 12, p_t12.stdout + p_t12.stderr)
        self.assertEqual(r_t12["status"], "TAINT_VIOLATION")
        for store_name in ("facts", "rules", "sim"):
            sp = memory_store.store_path(tainted_home, store_name)
            self.assertFalse(sp.exists(), f"{sp} must not exist after taint exit 12")


if __name__ == "__main__":
    unittest.main(verbosity=2)
