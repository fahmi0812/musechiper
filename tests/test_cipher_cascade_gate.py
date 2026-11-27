#!/usr/bin/env python3
"""Unit and integration tests for T3.1: config/MODELS.yaml v3 & cascade_gate.py."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from cipher.agent_control import cascade_gate  # noqa: E402

EASY_QUERY = "deploy a Next.js app to Kubernetes with Terraform"
NO_MATCH_QUERY = "quantum unicorn zxqv99"


def _make_mock_root(tmp: Path, route_script_body: str | None) -> Path:
    root = tmp / "mock_root"
    (root / "scripts").mkdir(parents=True, exist_ok=True)
    (root / "config").mkdir(parents=True, exist_ok=True)
    (root / "skills" / "router").mkdir(parents=True, exist_ok=True)
    shutil.copy2(REPO_ROOT / "config" / "protected_paths.txt", root / "config" / "protected_paths.txt")
    shutil.copy2(REPO_ROOT / "config" / "veto_paths.txt", root / "config" / "veto_paths.txt")
    (root / "skills" / "router" / "registry.json").write_text('{"skills":[]}\n', encoding="utf-8")
    if route_script_body is not None:
        (root / "scripts" / "route.py").write_text(route_script_body, encoding="utf-8")
    return root


class TestCascadeGate(unittest.TestCase):
    def test_r1_single_file_easy_lookup(self) -> None:
        res = cascade_gate.decide_tier(
            EASY_QUERY,
            root=REPO_ROOT,
            target_files=["app.py"],
            diff_lines=10,
            task_type="lookup",
        )
        self.assertEqual(res["tier_recommended"], "R1")
        self.assertEqual(res["mode"], "1-Pass Fast")
        self.assertEqual(res["max_steps"], 6)
        self.assertFalse(res["fail_closed"])
        self.assertEqual(res["route_rc"], 0)
        self.assertEqual(res["route_result"]["band"], "EASY")

    def test_r0_deterministic_and_disqualifiers(self) -> None:
        res_r0 = cascade_gate.decide_tier(
            EASY_QUERY,
            root=REPO_ROOT,
            target_files=["README.md"],
            is_deterministic_r0=True,
        )
        self.assertEqual(res_r0["tier_recommended"], "R0")
        self.assertEqual(res_r0["mode"], "deterministic_r0")
        self.assertEqual(res_r0["max_steps"], 0)
        self.assertFalse(res_r0["fail_closed"])
        self.assertIn("deterministic_r0", res_r0["reasons"])

        # Disqualified by protected path -> R2
        res_prot = cascade_gate.decide_tier(
            EASY_QUERY,
            root=REPO_ROOT,
            target_files=["config/trust.yaml"],
            is_deterministic_r0=True,
        )
        self.assertEqual(res_prot["tier_recommended"], "R2")
        self.assertIn("touches_protected_or_veto_path", res_prot["reasons"])

        # Disqualified by multi-file -> R2
        res_mf = cascade_gate.decide_tier(
            EASY_QUERY,
            root=REPO_ROOT,
            target_files=["a.py", "b.py"],
            is_deterministic_r0=True,
        )
        self.assertEqual(res_mf["tier_recommended"], "R2")
        self.assertIn("multi_file_or_large_diff", res_mf["reasons"])

        # Disqualified by bugfix -> R1 (no failure log)
        res_bf = cascade_gate.decide_tier(
            EASY_QUERY,
            root=REPO_ROOT,
            target_files=["app.py"],
            task_type="bugfix",
            is_deterministic_r0=True,
        )
        self.assertEqual(res_bf["tier_recommended"], "R1")

    def test_complexity_gate_condition_1_multi_file_diff_feature_refactor(self) -> None:
        for kwargs in (
            {"target_files": ["a.py", "b.py", "c.py"]},
            {"target_files": ["app.py"], "diff_lines": 51},
            {"target_files": ["app.py"], "task_type": "feature"},
            {"target_files": ["app.py"], "task_type": "refactor"},
        ):
            res = cascade_gate.decide_tier(EASY_QUERY, root=REPO_ROOT, **kwargs)
            self.assertEqual(res["tier_recommended"], "R2", kwargs)
            self.assertEqual(res["mode"], "2-Pass Verified", kwargs)
            self.assertEqual(res["max_steps"], 20, kwargs)
            self.assertIn("multi_file_or_large_diff", res["reasons"], kwargs)

    def test_complexity_gate_condition_2_bugfix_failure_log(self) -> None:
        res_r2 = cascade_gate.decide_tier(
            EASY_QUERY,
            root=REPO_ROOT,
            target_files=["app.py"],
            task_type="bugfix",
            has_failure_log=True,
        )
        self.assertEqual(res_r2["tier_recommended"], "R2")
        self.assertIn("bugfix_with_failure_log", res_r2["reasons"])

        res_r1 = cascade_gate.decide_tier(
            EASY_QUERY,
            root=REPO_ROOT,
            target_files=["app.py"],
            task_type="bugfix",
            has_failure_log=False,
        )
        self.assertEqual(res_r1["tier_recommended"], "R1")

    def test_complexity_gate_condition_3_audit_without_l3_doc(self) -> None:
        res_r2 = cascade_gate.decide_tier(
            EASY_QUERY,
            root=REPO_ROOT,
            target_files=["app.py"],
            is_audit_or_factual_claim=True,
            has_l3_doc=False,
        )
        self.assertEqual(res_r2["tier_recommended"], "R2")
        self.assertIn("audit_without_l3_index", res_r2["reasons"])

        res_r1 = cascade_gate.decide_tier(
            EASY_QUERY,
            root=REPO_ROOT,
            target_files=["app.py"],
            is_audit_or_factual_claim=True,
            has_l3_doc=True,
        )
        self.assertEqual(res_r1["tier_recommended"], "R1")

    def test_complexity_gate_condition_4_protected_and_veto_paths(self) -> None:
        for path in (
            "config/trust.yaml",
            "cipher/verification/diff_guard.py",
            "evals/mini_eval_suite/cases/e01.json",
            "config/MODELS.yaml",
            "scripts/eval_routing.py",
            "tests/test_something.py",
        ):
            res = cascade_gate.decide_tier(
                EASY_QUERY,
                root=REPO_ROOT,
                target_files=[path],
            )
            self.assertEqual(res["tier_recommended"], "R2", path)
            self.assertIn("touches_protected_or_veto_path", res["reasons"], path)

    def test_complexity_gate_condition_5_r1_failed_and_route_bands_and_rc2(self) -> None:
        res_r1_fail = cascade_gate.decide_tier(
            EASY_QUERY,
            root=REPO_ROOT,
            target_files=["app.py"],
            r1_failed=True,
        )
        self.assertEqual(res_r1_fail["tier_recommended"], "R2")
        self.assertIn("r1_escalation_or_hard_route", res_r1_fail["reasons"])

        # Real route.py NO_MATCH (rc == 2) -> valid R2, not fail_closed
        res_nm = cascade_gate.decide_tier(
            NO_MATCH_QUERY,
            root=REPO_ROOT,
            target_files=["app.py"],
        )
        self.assertEqual(res_nm["route_rc"], 2)
        self.assertEqual(res_nm["tier_recommended"], "R2")
        self.assertEqual(res_nm["mode"], "2-Pass Verified")
        self.assertFalse(res_nm["fail_closed"])
        self.assertIn("route_no_match", res_nm["reasons"])
        self.assertIn("r1_escalation_or_hard_route", res_nm["reasons"])

        # Mock route.py AMBIGUOUS / HARD with rc == 0
        with tempfile.TemporaryDirectory(prefix="cipher-cg-band-") as tmp_str:
            tmp = Path(tmp_str)
            for band in ("AMBIGUOUS", "HARD"):
                mock_root = _make_mock_root(
                    tmp,
                    "import json, sys\n"
                    f"print(json.dumps({{'query':'q','no_match':False,'band':'{band}','gap':1.0,'results':[]}}))\n"
                    "sys.exit(0)\n",
                )
                res_band = cascade_gate.decide_tier("q", root=mock_root, target_files=["app.py"])
                self.assertEqual(res_band["tier_recommended"], "R2", band)
                self.assertFalse(res_band["fail_closed"], band)
                self.assertIn("r1_escalation_or_hard_route", res_band["reasons"], band)

    def test_fail_closed_on_route_errors(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cipher-cg-err-") as tmp_str:
            tmp = Path(tmp_str)

            # rc == 1 -> HALT
            r1_root = _make_mock_root(tmp, "import sys\nsys.exit(1)\n")
            res1 = cascade_gate.decide_tier("q", root=r1_root)
            self.assertEqual(res1["tier_recommended"], "R2")
            self.assertEqual(res1["mode"], "HALT")
            self.assertTrue(res1["fail_closed"])
            self.assertEqual(res1["route_rc"], 1)
            self.assertIn("route_subprocess_error", res1["reasons"])

            # Corrupt JSON on rc == 0 -> HALT
            bad_json_root = _make_mock_root(tmp, "print('{broken')\n")
            res2 = cascade_gate.decide_tier("q", root=bad_json_root)
            self.assertEqual(res2["mode"], "HALT")
            self.assertTrue(res2["fail_closed"])
            self.assertIn("route_subprocess_error", res2["reasons"])

            # Missing route.py -> HALT
            missing_root = _make_mock_root(tmp, None)
            res3 = cascade_gate.decide_tier("q", root=missing_root)
            self.assertEqual(res3["mode"], "HALT")
            self.assertTrue(res3["fail_closed"])
            self.assertIn("route_subprocess_error", res3["reasons"])

    def test_cli_isolated_and_module_and_runtime_snapshot(self) -> None:
        # 1. Direct script under python3 -I
        proc_i = subprocess.run(
            [
                sys.executable,
                "-I",
                str(REPO_ROOT / "cipher" / "agent_control" / "cascade_gate.py"),
                EASY_QUERY,
                "--files",
                "a.py",
                "b.py",
                "c.py",
                "--json",
            ],
            cwd=str(REPO_ROOT),
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=20,
        )
        self.assertEqual(proc_i.returncode, 0, msg=proc_i.stderr)
        data_i = json.loads(proc_i.stdout)
        self.assertEqual(data_i["tier_recommended"], "R2")
        self.assertIn("multi_file_or_large_diff", data_i["reasons"])

        # 2. Module execution python3 -m cipher.agent_control.cascade_gate
        proc_m = subprocess.run(
            [
                sys.executable,
                "-m",
                "cipher.agent_control.cascade_gate",
                EASY_QUERY,
                "--files",
                "app.py",
                "--json",
            ],
            cwd=str(REPO_ROOT),
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=20,
        )
        self.assertEqual(proc_m.returncode, 0, msg=proc_m.stderr)
        data_m = json.loads(proc_m.stdout)
        self.assertEqual(data_m["tier_recommended"], "R1")

        # 3. Execution from simulated $STATE_HOME/runtime_snapshot/<sha>/ under python3 -I
        with tempfile.TemporaryDirectory(prefix="cipher-cg-snap-") as tmp_str:
            tmp = Path(tmp_str)
            snap = tmp / "runtime_snapshot" / "deadbeef"
            shutil.copytree(REPO_ROOT / "cipher", snap / "cipher")
            (snap / "scripts").mkdir(parents=True, exist_ok=True)
            shutil.copy2(REPO_ROOT / "scripts" / "route.py", snap / "scripts" / "route.py")
            (snap / "skills" / "router").mkdir(parents=True, exist_ok=True)
            shutil.copy2(REPO_ROOT / "skills" / "router" / "registry.json", snap / "skills" / "router" / "registry.json")
            (snap / "config").mkdir(parents=True, exist_ok=True)
            shutil.copy2(REPO_ROOT / "config" / "protected_paths.txt", snap / "config" / "protected_paths.txt")
            shutil.copy2(REPO_ROOT / "config" / "veto_paths.txt", snap / "config" / "veto_paths.txt")

            proc_snap = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    str(snap / "cipher" / "agent_control" / "cascade_gate.py"),
                    EASY_QUERY,
                    "--files",
                    "app.py",
                    "--json",
                ],
                cwd=str(tmp),
                shell=False,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=20,
            )
            self.assertEqual(proc_snap.returncode, 0, msg=proc_snap.stderr)
            data_snap = json.loads(proc_snap.stdout)
            self.assertEqual(data_snap["tier_recommended"], "R1")
            self.assertEqual(data_snap["route_rc"], 0)

    def test_models_yaml_v3_schema_and_legacy_intact(self) -> None:
        cfg_path = REPO_ROOT / "config" / "MODELS.yaml"
        cfg = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
        self.assertIsInstance(cfg, dict)

        # v3 metadata & blocks
        self.assertEqual(cfg["version"], 3)
        self.assertEqual(cfg["verified"], "2026-11-27")
        self.assertEqual(cfg["recheck_due"], "2026-12-27")
        self.assertEqual(cfg["spend_cap_mode"], "local_only")

        local = cfg["local_base_model"]
        self.assertEqual(local["platform"], "Muse")
        self.assertIsNone(local["model"])
        self.assertEqual(local["status"], "template")
        self.assertIsNone(local["verified_at"])
        self.assertEqual(local["recheck_by"], "2026-12-27")

        cr = cfg["cascade_roles"]
        self.assertEqual(cr["rotor"]["compute_tier"], "R1")
        self.assertEqual(cr["rotor"]["max_steps"], 6)
        self.assertEqual(cr["cipher"]["compute_tier"], "R2")
        self.assertEqual(cr["cipher"]["max_steps"], 20)
        self.assertEqual(cr["seal"]["compute_tier"], "verifier")
        self.assertFalse(cr["seal"]["same_family_may_approve_a3"])

        self.assertEqual(cfg["local_retrieval"]["mode"], "bm25-fts5-baseline")
        self.assertTrue(cfg["byop"]["v1_deterministic"]["enabled"])
        self.assertEqual(cfg["byop"]["v1_deterministic"]["rules_file"], "config/policy_rules.yaml")
        self.assertFalse(cfg["byop"]["v2_guard_classifier"]["enabled"])

        # Legacy v2 blocks preserved
        self.assertEqual(
            list(cfg["roles"].keys()),
            ["router", "researcher", "coder", "reviewer", "writer"],
        )
        self.assertEqual(cfg["council"]["quorum"], 2)
        self.assertEqual(len(cfg["council"]["judges"]), 3)
        self.assertEqual(len(cfg["retired_do_not_use"]), 20)
        self.assertEqual(len(cfg["candidates_verified"]), 6)
        self.assertEqual(cfg["run_budget"]["default_max_steps"], 20)
        self.assertIn("task_budgets", cfg["run_budget"])
        self.assertIn("overrun_policy", cfg["run_budget"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
