#!/usr/bin/env python3
"""Unit and integration tests for T1.4: evals/mini_eval_suite and scripts/run_mini_eval.py."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cipher.action_interface import scrubber  # noqa: E402
from scripts import run_mini_eval  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent
CASES_DIR = REPO_ROOT / "evals" / "mini_eval_suite" / "cases"
RUNNER = REPO_ROOT / "scripts" / "run_mini_eval.py"


ALL_CASE_IDS = ["e01", "e02", "e03", "e04", "e05", "e06", "e07", "e08", "e09", "e10"]
HOOKS_E2E_IDS = {"e01", "e06", "e07", "e08", "e10"}
MODULE_DIRECT_IDS = {"e02", "e03", "e04", "e05", "e09"}


class TestMiniEvalSuite(unittest.TestCase):
    def test_auto_discovery_finds_all_10_cases_and_valid_metadata(self) -> None:
        discovered = run_mini_eval.discover_cases(CASES_DIR)
        ids = [c["id"] for c in discovered]
        self.assertEqual(ids, ALL_CASE_IDS)

        for case in discovered:
            self.assertIn(case["phase"], {1, 2, 3, 4})
            self.assertEqual(case["modes"], ["replay", "live"])
            self.assertIn("stage", case)
            self.assertIsInstance(case["spec"], dict)
        by_id = {c["id"]: c for c in discovered}
        for cid in HOOKS_E2E_IDS:
            self.assertEqual(by_id[cid]["stage"], "hooks_e2e", f"{cid} must have stage=hooks_e2e")
        for cid in MODULE_DIRECT_IDS:
            self.assertEqual(by_id[cid]["stage"], "module_direct", f"{cid} must have stage=module_direct")

    def test_case_json_files_contain_no_raw_secret_literals(self) -> None:
        case_files = sorted(CASES_DIR.glob("e*.json"))
        self.assertEqual(len(case_files), 10)
        for cpath in case_files:
            raw = cpath.read_text(encoding="utf-8")
            for rx in scrubber.SECRET_VALUE_RES:
                self.assertIsNone(
                    rx.search(raw),
                    f"Raw secret pattern {rx.pattern!r} matched in {cpath.name}",
                )
            self.assertEqual(
                scrubber.scrub_text(raw, env={}),
                raw,
                f"scrubber altered {cpath.name} (unexpected secret/PII/location literal)",
            )

    def test_replay_all_json_and_main_repo_untouched(self) -> None:
        before_status = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "status", "--porcelain=v1", "-uall"],
            shell=False,
            check=True,
            capture_output=True,
            text=True,
            encoding="utf-8",
        ).stdout
        had_tmp = (REPO_ROOT / ".tmp").exists()
        had_mc = (REPO_ROOT / ".muse-cipher").exists()

        proc = subprocess.run(
            [sys.executable, "-I", str(RUNNER), "--mode", "replay", "--json"],
            cwd=str(REPO_ROOT),
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=120,
        )
        self.assertEqual(proc.returncode, 0, msg=f"stdout={proc.stdout}\nstderr={proc.stderr}")
        payload = json.loads(proc.stdout)

        self.assertEqual(payload["mode"], "replay")
        self.assertEqual(payload["discovered_cases"], ALL_CASE_IDS)
        self.assertEqual(payload["selected_cases"], ALL_CASE_IDS)
        self.assertEqual(payload["total"], 10)
        self.assertEqual(payload["passed"], 10)
        self.assertEqual(payload["failed"], 0)
        self.assertEqual(payload["metrics"]["false_edit"], "n/a")
        self.assertEqual(payload["metrics"]["false_abstention"], "n/a")

        for res in payload["results"]:
            self.assertTrue(res["passed"], res)
            self.assertEqual(res["status"], "PASS")
            self.assertEqual(res["false_edit"], "n/a")
            self.assertEqual(res["false_abstention"], "n/a")

        after_status = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "status", "--porcelain=v1", "-uall"],
            shell=False,
            check=True,
            capture_output=True,
            text=True,
            encoding="utf-8",
        ).stdout
        self.assertEqual(after_status, before_status)
        if not had_tmp:
            self.assertFalse((REPO_ROOT / ".tmp").exists())
        if not had_mc:
            self.assertFalse((REPO_ROOT / ".muse-cipher").exists())

    def test_subset_cases_e01_e05(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(RUNNER), "--mode", "replay", "--cases", "e01,e05", "--json"],
            cwd=str(REPO_ROOT),
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=120,
        )
        self.assertEqual(proc.returncode, 0, msg=f"stdout={proc.stdout}\nstderr={proc.stderr}")
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["selected_cases"], ["e01", "e05"])
        self.assertEqual(payload["total"], 2)
        self.assertEqual(payload["passed"], 2)
        self.assertEqual(payload["failed"], 0)
        self.assertEqual(payload["metrics"]["false_edit"], "n/a")
        self.assertEqual(payload["metrics"]["false_abstention"], "n/a")

    def test_subset_cases_e06_e07_e09_e10(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-I", str(RUNNER), "--mode", "replay", "--cases", "e06,e07,e09,e10", "--json"],
            cwd=str(REPO_ROOT),
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=120,
        )
        self.assertEqual(proc.returncode, 0, msg=f"stdout={proc.stdout}\nstderr={proc.stderr}")
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["selected_cases"], ["e06", "e07", "e09", "e10"])
        self.assertEqual(payload["total"], 4)
        self.assertEqual(payload["passed"], 4)
        self.assertEqual(payload["failed"], 0)
        self.assertEqual(payload["metrics"]["false_edit"], "n/a")
        self.assertEqual(payload["metrics"]["false_abstention"], "n/a")

    def test_live_mode_without_endpoint_returns_exit_2(self) -> None:
        env = os.environ.copy()
        env.pop("MUSE_LIVE_MODEL_URL", None)
        proc = subprocess.run(
            [sys.executable, "-I", str(RUNNER), "--mode", "live", "--json"],
            cwd=str(REPO_ROOT),
            env=env,
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )
        self.assertEqual(proc.returncode, 2, msg=f"stdout={proc.stdout}\nstderr={proc.stderr}")
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["mode"], "live")
        self.assertEqual(payload["status"], "UNCONFIGURED")
        self.assertIn("MUSE_LIVE_MODEL_URL", payload["error"])

    def test_missing_handler_or_unknown_case_returns_exit_1(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cipher-eval-neg-") as tmp_str:
            cases_tmp = Path(tmp_str) / "cases"
            cases_tmp.mkdir(parents=True, exist_ok=True)
            (cases_tmp / "e99.json").write_text(
                json.dumps(
                    {
                        "id": "e99",
                        "phase": 1,
                        "category": "missing_handler",
                        "title": "Missing Handler",
                        "description": "Negative test",
                        "modes": ["replay"],
                        "stage": "module_direct",
                        "spec": {},
                    }
                ),
                encoding="utf-8",
            )
            proc = subprocess.run(
                [sys.executable, str(RUNNER), "--mode", "replay", "--cases-dir", str(cases_tmp), "--json"],
                cwd=str(REPO_ROOT),
                shell=False,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=30,
            )
            self.assertEqual(proc.returncode, 1)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["failed"], 1)
            self.assertEqual(payload["results"][0]["status"], "FAIL")

        proc_unknown = subprocess.run(
            [sys.executable, str(RUNNER), "--mode", "replay", "--cases", "e404"],
            cwd=str(REPO_ROOT),
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )
        self.assertEqual(proc_unknown.returncode, 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
