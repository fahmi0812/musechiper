#!/usr/bin/env python3
"""Integration tests for T3.4 Bagian B (rsi_cycle.py + snapshot + 4 hooks + v3 decision log + scrubber)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

import decision_log  # noqa: E402
import rsi_cycle  # noqa: E402
from cipher.action_interface import scrubber  # noqa: E402
from cipher.context_state import home_resolver  # noqa: E402
from cipher.verification import diff_guard  # noqa: E402


def _ignore_pycache(_dir: str, names: list[str]) -> set[str]:
    return {n for n in names if n == "__pycache__" or n.endswith(".pyc")}


def _run(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
) -> tuple[int, str]:
    r = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd is not None else None,
        env=env,
        shell=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    return r.returncode, r.stdout + r.stderr


def _build_sandbox_repo(
    repo: Path,
    *,
    include_protected_paths: bool = True,
) -> None:
    (repo / "scripts").mkdir(parents=True, exist_ok=True)
    (repo / "config").mkdir(parents=True, exist_ok=True)
    (repo / "skills" / "router").mkdir(parents=True, exist_ok=True)
    (repo / "tests").mkdir(parents=True, exist_ok=True)
    (repo / "state").mkdir(parents=True, exist_ok=True)

    shutil.copytree(ROOT / "cipher", repo / "cipher", ignore=_ignore_pycache)
    for name in (
        "rsi_cycle.py",
        "run_budget.py",
        "decision_log.py",
        "scorecard.py",
        "route.py",
        "stop_cycle.py",
        "trust.py",
        "critique.py",
        "drift_check.py",
    ):
        shutil.copy2(ROOT / "scripts" / name, repo / "scripts" / name)

    for pat in ("*.yaml", "*.txt"):
        for cfg in (ROOT / "config").glob(pat):
            if not include_protected_paths and cfg.name == "protected_paths.txt":
                continue
            shutil.copy2(cfg, repo / "config" / cfg.name)

    shutil.copy2(
        ROOT / "skills" / "router" / "registry.json",
        repo / "skills" / "router" / "registry.json",
    )
    shutil.copytree(ROOT / "tests" / "bad", repo / "tests" / "bad")
    shutil.copytree(ROOT / "tests" / "good", repo / "tests" / "good")
    shutil.copy2(ROOT / "state" / "facts.json", repo / "state" / "facts.json")
    (repo / ".gitignore").write_text(".tmp/\n.muse-cipher/\n", encoding="utf-8")
    (repo / "README.md").write_text("sandbox\n", encoding="utf-8")

    rc_i, out_i = _run(["git", *diff_guard.HARDENED_GIT_FLAGS, "init", "-q", str(repo)])
    if rc_i != 0:
        raise RuntimeError(f"git init failed: {out_i}")
    _run(["git", *diff_guard.HARDENED_GIT_FLAGS, "-C", str(repo), "config", "user.name", "test"])
    _run(["git", *diff_guard.HARDENED_GIT_FLAGS, "-C", str(repo), "config", "user.email", "test@example.invalid"])
    _run(["git", *diff_guard.HARDENED_GIT_FLAGS, "-C", str(repo), "add", "-A"])
    rc_c, out_c = _run(["git", *diff_guard.HARDENED_GIT_FLAGS, "-C", str(repo), "commit", "-qm", "sandbox"])
    if rc_c != 0:
        raise RuntimeError(f"git commit failed: {out_c}")


def _make_v2_decision_tsv(path: Path) -> bytes:
    header = "\t".join(decision_log.COLUMNS_V2)
    row = "\t".join([
        "prevrun001",
        "2026-11-26T00:00:00+00:00",
        "2026-11-26T00:01:00+00:00",
        "HALT",
        "C",
        "prior cycle",
        "A0",
        "T1",
        "run_all_checks.sh",
        "abc1234",
        "",
        "",
        "",
        "",
        "",
        "",
        "",
        "T0=ok",
        "empty",
        "4",
        "0.10",
        "0",
        "historical v2 row",
    ])
    content = (header + "\n" + row + "\n").encode("utf-8")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    return content


class TestCipherRsiIntegration(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_ctx = tempfile.TemporaryDirectory(prefix="cipher-rsi-int-")
        self.tmp = Path(self.tmp_ctx.name)
        self.user_home = self.tmp / "user_home"
        self.user_home.mkdir(parents=True, exist_ok=True)
        self.state_home = self.tmp / "state_home"
        self.state_home.mkdir(parents=True, exist_ok=True)
        self.soul = self.tmp / "SOUL.md"
        self.soul.write_text(
            "<!-- muse-rsi:system:start -->\n## 1. Autonomy\ntest\n<!-- muse-rsi:system:end -->\n",
            encoding="utf-8",
        )
        self.env = dict(os.environ)
        self.env.pop("PYTHONPATH", None)
        self.env["HOME"] = str(self.user_home)
        self.env["MUSE_CIPHER_HOME"] = str(self.state_home)
        self.env["MUSE_RSI_HOME"] = str(self.state_home)
        self.env["MUSE_RSI_SOUL"] = str(self.soul)

    def tearDown(self) -> None:
        self.tmp_ctx.cleanup()

    def test_dry_run_does_not_mutate_v2_and_isolates_snapshot(self) -> None:
        repo = self.tmp / "repo_dry"
        _build_sandbox_repo(repo)
        v2_path = self.state_home / "decision.tsv"
        orig_bytes = _make_v2_decision_tsv(v2_path)

        rc, out = _run(
            [sys.executable, "-I", str(repo / "scripts" / "rsi_cycle.py"), "run", "--dry-run"],
            env=self.env,
        )
        dry_dir_match = re.search(r"dry-run: isolated state dir (\S+)", out)
        dry_dir = Path(dry_dir_match.group(1)) if dry_dir_match else None
        try:
            self.assertEqual(rc, 0, out)
            self.assertEqual(v2_path.read_bytes(), orig_bytes, "dry-run mutated decision.tsv v2!")
            self.assertFalse((self.state_home / "decision.v2.bak.tsv").exists())
            self.assertFalse(
                (self.state_home / "runtime_snapshot").exists(),
                "dry-run built runtime_snapshot in real state_home!",
            )
            self.assertIsNotNone(dry_dir, f"missing dry-run dir log in output:\n{out}")
            self.assertTrue((dry_dir / "runtime_snapshot").is_dir())
            self.assertIn("REPORT (dry-run):", out)
        finally:
            if dry_dir is not None and dry_dir.exists():
                shutil.rmtree(dry_dir, ignore_errors=True)

    def test_incomplete_manifest_and_tampered_snapshot_fail_closed_halt(self) -> None:
        # 1. Incomplete manifest: repo has cipher/ and config/limits.yaml, but no config/protected_paths.txt
        repo_inc = self.tmp / "repo_inc"
        _build_sandbox_repo(repo_inc, include_protected_paths=False)
        inc_home = self.tmp / "state_inc"
        inc_home.mkdir(parents=True, exist_ok=True)
        env_inc = dict(self.env, MUSE_CIPHER_HOME=str(inc_home), MUSE_RSI_HOME=str(inc_home))
        rc_inc, out_inc = _run(
            [sys.executable, "-I", str(repo_inc / "scripts" / "rsi_cycle.py"), "run"],
            env=env_inc,
        )
        self.assertEqual(rc_inc, rsi_cycle.EXIT_HALTED, out_inc)
        self.assertIn("HALT:", out_inc)
        self.assertIn("protected_paths.txt", out_inc)

        # 2. Tampered file inside runtime_snapshot -> fail-closed HALT (rc == 3)
        repo_ok = self.tmp / "repo_tamper"
        _build_sandbox_repo(repo_ok)
        rc_ok, out_ok = _run(
            [sys.executable, "-I", str(repo_ok / "scripts" / "rsi_cycle.py"), "run"],
            env=self.env,
        )
        self.assertEqual(rc_ok, 0, out_ok)

        snap_dirs = [
            p for p in (self.state_home / "runtime_snapshot").iterdir()
            if p.is_dir()
        ]
        self.assertEqual(len(snap_dirs), 1)
        target_file = snap_dirs[0] / "cipher" / "__init__.py"
        os.chmod(target_file, 0o644)
        target_file.write_text(target_file.read_text(encoding="utf-8") + "\n# tampered\n", encoding="utf-8")
        os.chmod(target_file, 0o444)

        rc_tamper, out_tamper = _run(
            [sys.executable, "-I", str(repo_ok / "scripts" / "rsi_cycle.py"), "run", "--fresh"],
            env=self.env,
        )
        self.assertEqual(rc_tamper, rsi_cycle.EXIT_HALTED, out_tamper)
        self.assertIn("HALT:", out_tamper)

    def test_escalate_with_unmigrated_v2_decision_file_halts_cleanly_exit_3(self) -> None:
        # Case A: explicit --decision-file pointing to unmigrated v2 file on Escalate (A5) path
        repo = self.tmp / "repo_esc"
        _build_sandbox_repo(repo)
        v2_file = self.tmp / "unmigrated_v2.tsv"
        orig_bytes = _make_v2_decision_tsv(v2_file)

        rc, out = _run(
            [
                sys.executable,
                "-I",
                str(repo / "scripts" / "rsi_cycle.py"),
                "run",
                "--action-class",
                "A5",
                "--hypothesis",
                "hard core change",
                "--decision-file",
                str(v2_file),
            ],
            env=self.env,
        )
        self.assertEqual(rc, rsi_cycle.EXIT_HALTED, out)
        self.assertNotIn("Traceback", out)
        self.assertIn("HALT:", out)
        self.assertEqual(v2_file.read_bytes(), orig_bytes)
        saved_state = json.loads((self.state_home / "cycle_state.json").read_text(encoding="utf-8"))
        self.assertEqual(saved_state["state"], "HALT")

        # Case B: resumed cycle at RISK hitting Escalate while state_home/decision.tsv is v2
        res_home = self.tmp / "state_resumed_v2"
        res_home.mkdir(parents=True, exist_ok=True)
        orig_res_bytes = _make_v2_decision_tsv(res_home / "decision.tsv")
        (res_home / "cycle_state.json").write_text(
            json.dumps({
                "run_id": "resumev20001",
                "state": "RISK",
                "started_at": "2026-11-27T00:00:00+00:00",
                "hypothesis": "resumed A5",
                "axis_target": "C",
                "action_class": "A5",
                "snapshot_commit": "",
                "commit_before": "abc1234",
                "steps_spent": 3,
                "history": [],
            }),
            encoding="utf-8",
        )
        env_res = dict(self.env, MUSE_CIPHER_HOME=str(res_home), MUSE_RSI_HOME=str(res_home))
        rc2, out2 = _run(
            [sys.executable, "-I", str(repo / "scripts" / "rsi_cycle.py"), "run"],
            env=env_res,
        )
        self.assertEqual(rc2, rsi_cycle.EXIT_HALTED, out2)
        self.assertNotIn("Traceback", out2)
        self.assertIn("HALT:", out2)
        self.assertEqual((res_home / "decision.tsv").read_bytes(), orig_res_bytes)
        saved2 = json.loads((res_home / "cycle_state.json").read_text(encoding="utf-8"))
        self.assertEqual(saved2["state"], "HALT")

    def test_single_writer_decision_tsv_and_sticky_taint_pre_stop(self) -> None:
        repo = self.tmp / "repo_sw"
        _build_sandbox_repo(repo)
        rc, out = _run(
            [sys.executable, "-I", str(repo / "scripts" / "rsi_cycle.py"), "run"],
            env=self.env,
        )
        self.assertEqual(rc, 0, out)

        dtsv = self.state_home / "decision.tsv"
        self.assertTrue(dtsv.is_file(), out)
        lines = [ln for ln in dtsv.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(lines), 2, f"Expected exactly 1 header + 1 row, got {len(lines)}:\n{lines}")
        header_cols = lines[0].split("\t")
        row_cols = lines[1].split("\t")
        self.assertEqual(header_cols, decision_log.COLUMNS_V3)
        self.assertEqual(len(header_cols), 29)
        self.assertEqual(len(row_cols), 29)

        row_map = dict(zip(header_cols, row_cols))
        self.assertEqual(row_map["outcome"], "empty")
        run_id = row_map["run_id"]
        pre_stop_state = self.state_home / "runs" / run_id / "pre_stop_state.json"
        self.assertTrue(pre_stop_state.is_file(), "pre_stop hook did not execute")
        ps_data = json.loads(pre_stop_state.read_text(encoding="utf-8"))
        self.assertFalse(ps_data["decision_log_written"], "pre_stop must skip decision.tsv when called by rsi_cycle")

        # Sticky taint (pre_stop rc == 12) -> state_report raises Halt('sticky taint violation...')
        old_env = {k: os.environ.get(k) for k in ("HOME", "MUSE_CIPHER_HOME", "MUSE_RSI_HOME", "MUSE_RSI_SOUL")}
        try:
            os.environ["HOME"] = str(self.user_home)
            os.environ["MUSE_CIPHER_HOME"] = str(self.state_home)
            os.environ["MUSE_RSI_HOME"] = str(self.state_home)
            os.environ["MUSE_RSI_SOUL"] = str(self.soul)

            c = rsi_cycle.Cycle(repo=repo, home=self.state_home, state_home=self.state_home)
            c.state_precheck()
            c.outcome = "empty"
            home_resolver.raise_taint(
                self.state_home,
                c.run_id,
                workspace=repo,
                reason="simulated_external_fetch",
                source="fetch_web",
            )
            l4_prop = self.state_home / "runs" / c.run_id / "l4_proposals.jsonl"
            l4_prop.parent.mkdir(parents=True, exist_ok=True)
            l4_prop.write_text(
                json.dumps({
                    "target": "facts",
                    "op": "add",
                    "entry_id": "f_taint_01",
                    "payload": {
                        "id": "f_taint_01",
                        "domain": "test",
                        "statement": "tainted fact",
                        "source_tx_id": "$CURRENT_RUN_TX",
                        "taint_state": "clean",
                        "status": "active",
                        "ref_files": [],
                        "helpful_count": 0,
                        "harmful_count": 0,
                        "valid_at": "2026-11-27T00:00:00Z",
                        "invalid_at": None,
                    },
                }) + "\n",
                encoding="utf-8",
            )
            with self.assertRaises(rsi_cycle.Halt) as ctx:
                c.state_report()
            self.assertIn("sticky taint violation", str(ctx.exception))
        finally:
            for k, v in old_env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    def test_state_learn_scrubs_runtime_fake_secret(self) -> None:
        repo = self.tmp / "repo_learn"
        _build_sandbox_repo(repo)
        fake_sk = ("sk" + "-") + "learnScrubTestToken0123456789ABCD"
        fake_gh = ("ghp" + "_") + "learnScrubGitHubToken0123456789AB"

        c = rsi_cycle.Cycle(
            repo=repo,
            home=self.state_home,
            state_home=self.state_home,
            hypothesis=f"fix auth leak {fake_sk}",
        )
        c.checker_cmd = f"env API_KEY={fake_sk}"
        c.critic_verdicts = f"Bearer {fake_gh}"
        c.outcome = "accepted"
        c.state_learn()

        traj_path = self.state_home / "trajectory.jsonl"
        self.assertTrue(traj_path.is_file())
        raw = traj_path.read_text(encoding="utf-8")
        self.assertNotIn(fake_sk, raw)
        self.assertNotIn(fake_gh, raw)
        self.assertIn(scrubber.REDACTED_SECRET, raw)
        parsed = json.loads(raw.strip().splitlines()[-1])
        self.assertIn(scrubber.REDACTED_SECRET, parsed["hypothesis"])
        self.assertIn(scrubber.REDACTED_SECRET, parsed["critic_verdicts"])


if __name__ == "__main__":
    unittest.main(verbosity=1)
