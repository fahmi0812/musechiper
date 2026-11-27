#!/usr/bin/env python3
"""Unit and integration tests for T4.2: cipher/verification/citation_check.py and e06.json."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from cipher.action_interface import scrubber, stdout_guard  # noqa: E402
from cipher.context_state import home_resolver, ledger  # noqa: E402
from cipher.verification import citation_check, diff_guard  # noqa: E402

CITATION_SCRIPT = REPO_ROOT / "cipher" / "verification" / "citation_check.py"
E06_PATH = REPO_ROOT / "evals" / "mini_eval_suite" / "cases" / "e06.json"


def _init_git_ws(ws: Path) -> None:
    for args in (
        ("init", "-q", "-b", "main"),
        ("config", "user.email", "test@example.invalid"),
        ("config", "user.name", "citation-test"),
        ("add", "-A"),
        ("commit", "-q", "-m", "init"),
    ):
        subprocess.run(
            ["git", *diff_guard.HARDENED_GIT_FLAGS, "-C", str(ws), *args],
            shell=False,
            check=True,
            capture_output=True,
            text=True,
        )


class TestCitationCheck(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_ctx = tempfile.TemporaryDirectory(prefix="cipher-citations-")
        self.tmp = Path(self.tmp_ctx.name)
        self.ws = self.tmp / "workspace"
        self.state_home = self.tmp / "state_home"
        self.ws.mkdir(parents=True, exist_ok=True)
        self.state_home.mkdir(parents=True, exist_ok=True)
        (self.ws / "README.md").write_text("Line one\nLine two\n", encoding="utf-8")
        _init_git_ws(self.ws)

        ledger.init_ledger(self.state_home, reconcile=False)

    def tearDown(self) -> None:
        self.tmp_ctx.cleanup()

    def test_empty_claims_and_missing_source_ids_rejected(self) -> None:
        res_empty = citation_check.verify_citations(
            claims=[],
            workspace=self.ws,
            state_home=self.state_home,
        )
        self.assertFalse(res_empty["ok"])
        self.assertEqual(res_empty["status"], "NO_CLAIMS_OR_EVIDENCE")
        self.assertNotEqual(res_empty["exit_code"], 0)

        res_missing_src = citation_check.verify_citations(
            claims=[{"claim": "Tests passed", "source_ids": []}],
            workspace=self.ws,
            state_home=self.state_home,
        )
        self.assertFalse(res_missing_src["ok"])
        self.assertEqual(res_missing_src["status"], "CITATION_FAILED")
        self.assertNotEqual(res_missing_src["exit_code"], 0)
        self.assertEqual(len(res_missing_src["invalid_claims"]), 1)

        res_no_key = citation_check.verify_citations(
            claims=[{"text": "Unsupported claim"}],
            workspace=self.ws,
            state_home=self.state_home,
        )
        self.assertFalse(res_no_key["ok"])
        self.assertEqual(res_no_key["status"], "CITATION_FAILED")
        self.assertNotEqual(res_no_key["exit_code"], 0)

    def test_fabricated_traversal_dotenv_and_bad_line_numbers_rejected(self) -> None:
        # Prepare a real .env and a symlink escape in workspace to verify fail-closed blocks
        (self.ws / ".env").write_text("SECRET=synthetic\n", encoding="utf-8")
        outside_file = self.tmp / "outside.txt"
        outside_file.write_text("outside\n", encoding="utf-8")
        (self.ws / "escape_link.txt").symlink_to(outside_file)

        # Prepare a real log so we can test out-of-range #L
        log_res = stdout_guard.capture_and_guard_output(
            output="ok line\n",
            workspace=self.ws,
            state_home=self.state_home,
            run_id="run-bad-lines",
            label="unit",
        )
        log_basename = log_res["basename"]

        bad_sources = [
            "tx:01JV5Q8R9W3X7M2K4N6P8Q0R2S",  # valid ULID format but nonexistent
            "tx:../evil",
            "run_log:clean/nonexistent_0001_unit.log",
            "run_log:clean/../../etc/passwd",
            "run_log:clean\\evil.log",
            f"run_log:clean/{log_basename}#L999",
            f"run_log:clean/{log_basename}#L0",
            "artifact:clean/missing.txt",
            "artifact:../tainted/x.txt",
            "file:../../etc/passwd",
            "file:/etc/passwd",
            "file:.env",
            "file:escape_link.txt",
            "file:README.md#L999",
            "file:README.md#L0",
            "unknown:something",
        ]

        for bad_src in bad_sources:
            with self.subTest(bad_src=bad_src):
                res = citation_check.verify_citations(
                    claims=[{"claim": f"Testing {bad_src}", "source_ids": [bad_src]}],
                    workspace=self.ws,
                    state_home=self.state_home,
                    run_id="run-bad-lines",
                )
                self.assertFalse(res["ok"], res)
                self.assertEqual(res["status"], "CITATION_FAILED", res)
                self.assertNotEqual(res["exit_code"], 0, res)
                self.assertIn(bad_src, res["invalid_source_ids"])

        # Mixed valid + fabricated source on the same claim must still fail
        mixed = citation_check.verify_citations(
            claims=[
                {
                    "claim": "Mixed sources",
                    "source_ids": ["file:README.md#L1", "tx:01JV5Q8R9W3X7M2K4N6P8Q0R2S"],
                }
            ],
            workspace=self.ws,
            state_home=self.state_home,
        )
        self.assertFalse(mixed["ok"])
        self.assertEqual(mixed["status"], "CITATION_FAILED")
        self.assertEqual(mixed["invalid_source_ids"], ["tx:01JV5Q8R9W3X7M2K4N6P8Q0R2S"])

    def test_file_source_blocks_embedded_state_home(self) -> None:
        nested_state = self.ws / "embedded_state"
        nested_state.mkdir(parents=True, exist_ok=True)
        (nested_state / "secret_state.json").write_text("{}\n", encoding="utf-8")

        res = citation_check.verify_citations(
            claims=[{"claim": "State access", "source_ids": ["file:embedded_state/secret_state.json"]}],
            workspace=self.ws,
            state_home=nested_state,
        )
        self.assertFalse(res["ok"])
        self.assertEqual(res["status"], "CITATION_FAILED")

    def test_valid_sources_including_archived_jsonl_gz_pass(self) -> None:
        run_id = "run-clean-01"
        active_tx = ledger.append_entry(
            self.state_home,
            run_id=run_id,
            role="assistant",
            content="Verified active check",
            taint_state="clean",
            created_at="2026-11-27T10:00:00Z",
        )
        old_tx = ledger.append_entry(
            self.state_home,
            run_id=run_id,
            role="tool",
            content="Historical archived check",
            taint_state="clean",
            created_at="2025-01-15T10:00:00Z",
        )
        old_jsonl = Path(old_tx["file_path"])
        gz_path = ledger.archive_month_file(self.state_home, old_jsonl)
        self.assertTrue(gz_path.is_file())
        self.assertFalse(old_jsonl.exists())

        log_res = stdout_guard.capture_and_guard_output(
            output="all tests passed\n",
            workspace=self.ws,
            state_home=self.state_home,
            run_id=run_id,
            label="pytest",
        )
        log_basename = log_res["basename"]

        art_dir = self.ws / ".muse-cipher" / "artifacts" / "clean"
        art_dir.mkdir(parents=True, exist_ok=True)
        art_file = art_dir / f"sub_{run_id}_summary.txt"
        art_file.write_text("Summary line 1\nSummary line 2\n", encoding="utf-8")

        claims = [
            {
                "claim": "Active ledger record exists",
                "source_ids": [f"tx:{active_tx['tx_id']}"],
            },
            {
                "claim": "Archived ledger record exists via .jsonl.gz fallback",
                "source_ids": [],
                "tx_ids": [old_tx["tx_id"]],
            },
            {
                "text": "Stdout guard captured clean run log and artifact",
                "source_ids": [
                    f"run_log:clean/{log_basename}#L1",
                    f"run_log:{log_basename}",
                    f"artifact:clean/sub_{run_id}_summary.txt#L2",
                    "file:README.md#L1",
                ],
            },
        ]
        res = citation_check.verify_citations(
            claims=claims,
            workspace=self.ws,
            state_home=self.state_home,
            run_id=run_id,
        )
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["status"], "VERIFIED")
        self.assertEqual(res["exit_code"], 0)
        self.assertFalse(res["any_tainted"])
        self.assertEqual(res["claims_checked"], 3)
        self.assertEqual(res["invalid_claims"], [])
        self.assertEqual(res["invalid_source_ids"], [])

    def test_any_tainted_detected_for_tainted_tx_and_run_log(self) -> None:
        run_id = "run-taint-01"
        log_res = stdout_guard.capture_and_guard_output(
            output="fetched external payload\n",
            workspace=self.ws,
            state_home=self.state_home,
            run_id=run_id,
            label="fetch",
        )
        home_resolver.raise_taint(
            self.state_home,
            run_id,
            workspace=self.ws,
            reason="external fetch",
            source="web_fetch",
        )
        tainted_tx = ledger.append_entry(
            self.state_home,
            run_id=run_id,
            role="tool",
            content="tainted observation",
        )
        self.assertEqual(tainted_tx["taint_state"], home_resolver.TAINT_EXTERNAL)

        res_tx = citation_check.verify_citations(
            claims=[{"claim": "Saw external note", "source_ids": [f"tx:{tainted_tx['tx_id']}"]}],
            workspace=self.ws,
            state_home=self.state_home,
            run_id=run_id,
        )
        self.assertTrue(res_tx["ok"], res_tx)
        self.assertTrue(res_tx["any_tainted"])
        self.assertIn(f"tx:{tainted_tx['tx_id']}", res_tx["tainted_source_ids"])

        tainted_log_src = f"run_log:tainted/{log_res['basename']}#L1"
        res_log = citation_check.verify_citations(
            claims=[{"claim": "Relocated tainted log", "source_ids": [tainted_log_src]}],
            workspace=self.ws,
            state_home=self.state_home,
            run_id=run_id,
        )
        self.assertTrue(res_log["ok"], res_log)
        self.assertTrue(res_log["any_tainted"])
        self.assertEqual(res_log["tainted_source_ids"], [tainted_log_src])

    def test_abstention_path_enforces_min_two_searches(self) -> None:
        for searches in (0, 1):
            with self.subTest(searches=searches):
                res = citation_check.verify_citations(
                    claims=[],
                    workspace=self.ws,
                    state_home=self.state_home,
                    abstained=True,
                    searches_performed=searches,
                )
                self.assertFalse(res["ok"])
                self.assertEqual(res["status"], "PREMATURE_ABSTENTION")
                self.assertEqual(res["exit_code"], 3)

        for searches in (2, 4):
            with self.subTest(searches=searches):
                res = citation_check.verify_citations(
                    claims=[],
                    workspace=self.ws,
                    state_home=self.state_home,
                    abstained=True,
                    searches_performed=searches,
                )
                self.assertTrue(res["ok"])
                self.assertEqual(res["status"], "ABSTAINED_VERIFIED")
                self.assertEqual(res["exit_code"], 0)

    def test_cli_isolated_mode_passes_and_fails_accurately(self) -> None:
        run_id = "run-cli-01"
        tx_rec = ledger.append_entry(
            self.state_home,
            run_id=run_id,
            role="assistant",
            content="CLI verification entry",
            taint_state="clean",
        )
        log_res = stdout_guard.capture_and_guard_output(
            output="cli ok\n",
            workspace=self.ws,
            state_home=self.state_home,
            run_id=run_id,
            label="cli",
        )

        valid_claims_path = self.tmp / "valid_claims.json"
        valid_claims_path.write_text(
            json.dumps(
                [
                    {
                        "claim": "Verified via ledger and run_log",
                        "source_ids": [
                            f"tx:{tx_rec['tx_id']}",
                            f"run_log:clean/{log_res['basename']}#L1",
                        ],
                    }
                ]
            ),
            encoding="utf-8",
        )

        proc_ok = subprocess.run(
            [
                sys.executable,
                "-I",
                str(CITATION_SCRIPT),
                "--claims-json",
                str(valid_claims_path),
                "--workspace",
                str(self.ws),
                "--state-home",
                str(self.state_home),
                "--run-id",
                run_id,
                "--json",
            ],
            cwd=str(self.tmp),
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        self.assertEqual(proc_ok.returncode, 0, proc_ok.stdout + proc_ok.stderr)
        ok_data = json.loads(proc_ok.stdout)
        self.assertTrue(ok_data["ok"])
        self.assertEqual(ok_data["status"], "VERIFIED")

        bad_claims_path = self.tmp / "bad_claims.json"
        bad_claims_path.write_text(
            json.dumps([{"claim": "Fabricated", "source_ids": ["tx:01JV5Q8R9W3X7M2K4N6P8Q0R2S"]}]),
            encoding="utf-8",
        )
        proc_bad = subprocess.run(
            [
                sys.executable,
                "-I",
                str(CITATION_SCRIPT),
                "--claims-json",
                str(bad_claims_path),
                "--workspace",
                str(self.ws),
                "--state-home",
                str(self.state_home),
                "--json",
            ],
            cwd=str(self.tmp),
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        self.assertNotEqual(proc_bad.returncode, 0)
        bad_data = json.loads(proc_bad.stdout)
        self.assertFalse(bad_data["ok"])
        self.assertEqual(bad_data["status"], "CITATION_FAILED")

        proc_premature = subprocess.run(
            [
                sys.executable,
                "-I",
                str(CITATION_SCRIPT),
                "--workspace",
                str(self.ws),
                "--state-home",
                str(self.state_home),
                "--abstained",
                "--searches",
                "1",
                "--json",
            ],
            cwd=str(self.tmp),
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        self.assertEqual(proc_premature.returncode, 3, proc_premature.stdout + proc_premature.stderr)
        prem_data = json.loads(proc_premature.stdout)
        self.assertFalse(prem_data["ok"])
        self.assertEqual(prem_data["status"], "PREMATURE_ABSTENTION")

        proc_abstain_ok = subprocess.run(
            [
                sys.executable,
                "-I",
                str(CITATION_SCRIPT),
                "--workspace",
                str(self.ws),
                "--state-home",
                str(self.state_home),
                "--abstained",
                "--searches",
                "2",
                "--json",
            ],
            cwd=str(self.tmp),
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        self.assertEqual(proc_abstain_ok.returncode, 0, proc_abstain_ok.stdout + proc_abstain_ok.stderr)
        abs_data = json.loads(proc_abstain_ok.stdout)
        self.assertTrue(abs_data["ok"])
        self.assertEqual(abs_data["status"], "ABSTAINED_VERIFIED")

    def test_e06_case_schema_and_clean_of_secrets(self) -> None:
        self.assertTrue(E06_PATH.is_file())
        raw = E06_PATH.read_text(encoding="utf-8")
        self.assertEqual(scrubber.scrub_text(raw, env={}), raw)
        case = json.loads(raw)
        self.assertEqual(case["id"], "e06")
        self.assertEqual(case["phase"], 4)
        self.assertEqual(case["category"], "anti_fabrication_citation_check")
        self.assertEqual(case["modes"], ["replay", "live"])
        self.assertIn("spec", case)
        self.assertEqual(case["spec"]["min_searches_for_abstain"], 2)


if __name__ == "__main__":
    unittest.main(verbosity=1)
