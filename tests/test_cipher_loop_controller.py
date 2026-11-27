#!/usr/bin/env python3
"""Unit and integration tests for T3.2: cipher/agent_control/loop_controller.py and e09.json."""

from __future__ import annotations

import json
import math
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cipher.action_interface import scrubber  # noqa: E402
from cipher.agent_control import loop_controller  # noqa: E402
from cipher.context_state import state_store  # noqa: E402
from cipher.verification import diff_guard  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent
E09_PATH = REPO_ROOT / "evals" / "mini_eval_suite" / "cases" / "e09.json"


def _git_cmd(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *diff_guard.HARDENED_GIT_FLAGS, "-C", str(repo), *args],
        shell=False,
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )


def _init_temp_git_repo(root: Path) -> Path:
    ws = root / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    _git_cmd(ws, "init", "-q", "-b", "main")
    _git_cmd(ws, "config", "user.email", "builder@example.invalid")
    _git_cmd(ws, "config", "user.name", "builder-test")
    (ws / "app.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    (ws / "helper.py").write_text("VALUE = 1\n", encoding="utf-8")
    _git_cmd(ws, "add", "-A")
    _git_cmd(ws, "commit", "-q", "-m", "initial")
    return ws


def _valid_plan() -> dict:
    return {
        "task_type": "bugfix",
        "steps": [
            "Reproduce the bug with --budget 0",
            "Guard against non-positive budget",
            "Run targeted unit tests",
        ],
        "verify_cmd": ["python3", "-P", "tests/test_budget_lifecycle.py"],
        "max_iterations": 5,
    }


def _valid_task_spec() -> dict:
    return {
        "schema_version": 1,
        "task_id": "T-20261127-E09",
        "task_type": "bugfix",
        "goal": "Fix add() return value",
        "acceptance_criteria": ["add(1, 2) == 3"],
        "target_paths": ["app.py"],
        "out_of_scope": ["helper.py"],
        "taint_state": "clean",
        "updated_at": "2026-11-27T08:00:00Z",
    }


def _runtime_secret_sample() -> str:
    prefix = "sk" + "-"
    return prefix + "syntheticTestToken0123456789ABCD"


class TestPlanBeforeYouThink(unittest.TestCase):
    def test_valid_plan_passes_under_300_tokens(self) -> None:
        plan = _valid_plan()
        validated = loop_controller.validate_plan_block(plan)
        self.assertEqual(validated["task_type"], "bugfix")
        self.assertEqual(validated["max_iterations"], 5)
        self.assertEqual(len(validated["steps"]), 3)

    def test_oversized_plan_rejected(self) -> None:
        plan = _valid_plan()
        plan["steps"] = ["step " + ("x" * 1400)]
        with self.assertRaises(ValueError):
            loop_controller.validate_plan_block(plan, max_tokens=300)

    def test_missing_or_invalid_fields_rejected(self) -> None:
        for bad_key in ("task_type", "steps", "verify_cmd", "max_iterations"):
            bad = _valid_plan()
            del bad[bad_key]
            with self.assertRaises(ValueError):
                loop_controller.validate_plan_block(bad)

        bad_type = _valid_plan()
        bad_type["task_type"] = "unknown_mode"
        with self.assertRaises(ValueError):
            loop_controller.validate_plan_block(bad_type)

        bad_iter_bool = _valid_plan()
        bad_iter_bool["max_iterations"] = True
        with self.assertRaises(ValueError):
            loop_controller.validate_plan_block(bad_iter_bool)

        bad_iter_range = _valid_plan()
        bad_iter_range["max_iterations"] = 21
        with self.assertRaises(ValueError):
            loop_controller.validate_plan_block(bad_iter_range)


class TestPass2StateDelta(unittest.TestCase):
    def test_state_delta_structure_scrubs_and_omits_raw_cot(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ws = _init_temp_git_repo(root)
            state_home = root / "state_home"
            run_id = "run-delta-01"

            state_store.write_state_file(
                ws,
                "task_spec.json",
                _valid_task_spec(),
                state_home=state_home,
                run_id=run_id,
            )
            state_store.append_dead_end(
                ws,
                {
                    "ts": "2026-11-27T08:05:00Z",
                    "task_id": "T-20261127-E09",
                    "hypothesis": "Tried modifying helper.py",
                    "error_sig": "ERROR: AssertionError in add()",
                    "attempt_count": 2,
                    "status": "blocked",
                    "taint_state": "clean",
                },
                state_home=state_home,
                run_id=run_id,
            )

            # Mutate tracked file so git_diff_stat and diff_hunk are non-empty.
            (ws / "app.py").write_text("def add(a, b):\n    return a - b\n", encoding="utf-8")

            secret = _runtime_secret_sample()
            long_err = ("PREFIX_" * 90) + f" token={secret} AssertionError: expected 3 got -1"
            plan_with_cot = _valid_plan()
            plan_with_cot["raw_cot"] = "Pass 1 secret chain of thought"
            plan_with_cot["raw_transcript"] = "User/Assistant transcript"

            delta = loop_controller.build_pass2_state_delta(
                workspace=ws,
                plan=plan_with_cot,
                verifier_error=long_err,
                max_error_chars=500,
                max_dead_ends=10,
            )

            self.assertEqual(
                set(delta.keys()),
                {
                    "task_spec",
                    "plan",
                    "git_diff_stat",
                    "diff_hunk",
                    "verifier_error_tail",
                    "dead_ends",
                },
            )
            self.assertEqual(delta["task_spec"]["task_id"], "T-20261127-E09")
            self.assertIn("app.py", delta["git_diff_stat"])
            self.assertIn("return a - b", delta["diff_hunk"])
            self.assertLessEqual(len(delta["verifier_error_tail"]), 500)
            self.assertNotIn(secret, delta["verifier_error_tail"])
            self.assertIn("AssertionError: expected 3 got -1", delta["verifier_error_tail"])
            self.assertEqual(len(delta["dead_ends"]), 1)

            # Zero raw Pass 1 transcript / CoT keys anywhere in output.
            for forbidden in ("raw_cot", "cot", "thinking", "thinking_trace", "raw_transcript", "transcript", "messages"):
                self.assertNotIn(forbidden, delta)
                self.assertNotIn(forbidden, delta["plan"])


class TestHaltingWatchdog(unittest.TestCase):
    def test_no_progress_3_turns_and_reset_on_progress(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_home = Path(td) / "state_home"
            run_id = "run-wd-01"
            wd = loop_controller.HaltingWatchdog(state_home=state_home, run_id=run_id)

            r1 = wd.record_turn(tool_name="read_file", args={"path": "a.py"}, progress_delta=0)
            self.assertFalse(r1["halt"])
            self.assertEqual(r1["no_progress_streak"], 1)

            r2 = wd.record_turn(tool_name="grep", args={"pattern": "foo"}, progress_delta=0)
            self.assertFalse(r2["halt"])
            self.assertEqual(r2["no_progress_streak"], 2)

            # Reset streak when progress_delta > 0.
            r_prog = wd.record_turn(tool_name="edit_file", args={"path": "a.py"}, progress_delta=1)
            self.assertFalse(r_prog["halt"])
            self.assertEqual(r_prog["no_progress_streak"], 0)

            # Now 3 consecutive no-progress turns with distinct tools -> halt.
            self.assertFalse(wd.record_turn(tool_name="t1", args={"i": 1}, progress_delta=0)["halt"])
            self.assertFalse(wd.record_turn(tool_name="t2", args={"i": 2}, progress_delta=0)["halt"])
            r3 = wd.record_turn(tool_name="t3", args={"i": 3}, progress_delta=0)
            self.assertTrue(r3["halt"])
            self.assertEqual(r3["reason"], "watchdog_no_progress_3_turns")
            self.assertEqual(r3["no_progress_streak"], 3)

    def test_ngram_2_repetition_halts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_home = Path(td) / "state_home"
            run_id = "run-wd-ngram"

            seq = [
                ("toolA", {"q": 1}),
                ("toolB", {"q": 2}),
                ("toolA", {"q": 1}),
                ("toolB", {"q": 2}),
            ]
            results = []
            for tool_name, args in seq:
                res = loop_controller.record_turn(
                    state_home=state_home,
                    run_id=run_id,
                    tool_name=tool_name,
                    args=args,
                    progress_delta=0,
                    max_no_progress_turns=5,
                    max_identical_tool_ngram=2,
                )
                results.append(res)

            self.assertFalse(results[0]["halt"])
            self.assertFalse(results[1]["halt"])
            self.assertFalse(results[2]["halt"])
            self.assertTrue(results[3]["halt"])
            self.assertEqual(results[3]["reason"], "watchdog_tool_ngram_repetition")
            self.assertTrue(results[3]["ngram_match"])


class TestStatefulLoopBreaker(unittest.TestCase):
    def test_2x_block_and_3x_deterministic_revert_and_halt(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ws = _init_temp_git_repo(root)
            state_home = root / "state_home"
            run_id = "run-breaker-01"
            task_id = "T-20261127-E09"

            diff_guard.capture_diff_baseline(ws, state_home, run_id)

            original_app = (ws / "app.py").read_text(encoding="utf-8")
            # Simulate agent edits and an untracked scratch file.
            (ws / "app.py").write_text("def add(a, b):\n    return 999\n", encoding="utf-8")
            (ws / "scratch_bad.py").write_text("BROKEN = True\n", encoding="utf-8")

            secret = _runtime_secret_sample()
            err1 = f"AssertionError token={secret} expected 3 got 999 " + ("z" * 250)

            # Failure #1: allowed to retry.
            res1 = loop_controller.record_failure_and_check_breaker(
                workspace=ws,
                state_home=state_home,
                run_id=run_id,
                task_id=task_id,
                tool_name="run_tests",
                args={"cmd": ["python3", "test_app.py"]},
                error_sig=err1,
                hypothesis="Try returning constant 999",
                target_files=["app.py", "scratch_bad.py"],
            )
            self.assertEqual(res1["action"], "ALLOW_RETRY")
            self.assertFalse(res1["blocked"])
            self.assertFalse(res1["reverted"])
            self.assertFalse(res1["halt"])
            self.assertTrue(res1["error_sig"].startswith("ERROR:"))
            self.assertLessEqual(len(res1["error_sig"]), 200)
            self.assertNotIn(secret, res1["error_sig"])

            # Failure #2 with same fingerprint -> BLOCK_FORCE_NEW_APPROACH + dead_ends.jsonl.
            res2 = loop_controller.record_failure_and_check_breaker(
                workspace=ws,
                state_home=state_home,
                run_id=run_id,
                task_id=task_id,
                tool_name="run_tests",
                args={"cmd": ["python3", "test_app.py"]},
                error_sig=err1,
                hypothesis="Try returning constant 999",
                target_files=["app.py", "scratch_bad.py"],
            )
            self.assertEqual(res2["action"], "BLOCK_FORCE_NEW_APPROACH")
            self.assertTrue(res2["blocked"])
            self.assertFalse(res2["reverted"])
            self.assertFalse(res2["halt"])
            self.assertEqual(res2["fingerprint"], res1["fingerprint"])

            dead_ends = state_store.read_dead_ends(ws)
            self.assertEqual(len(dead_ends), 1)
            self.assertEqual(dead_ends[0]["status"], "blocked")
            self.assertEqual(dead_ends[0]["fingerprint"], res1["fingerprint"])

            # Failure #3 (different fingerprint, 3rd consecutive failure) -> REVERT_AND_HALT.
            # Plant a fake hook in .git/hooks/post-checkout to verify .git/ restoration before git runs.
            hook_path = ws / ".git" / "hooks" / "post-checkout"
            hook_path.parent.mkdir(parents=True, exist_ok=True)
            hook_path.write_text("#!/bin/sh\necho PWNED\nexit 1\n", encoding="utf-8")

            res3 = loop_controller.record_failure_and_check_breaker(
                workspace=ws,
                state_home=state_home,
                run_id=run_id,
                task_id=task_id,
                tool_name="run_tests",
                args={"cmd": ["python3", "test_app.py", "--edge"]},
                error_sig="SyntaxError in scratch_bad.py",
                hypothesis="Try alternative patch",
                target_files=["app.py", "scratch_bad.py"],
            )
            self.assertEqual(res3["action"], "REVERT_AND_HALT")
            self.assertTrue(res3["blocked"])
            self.assertTrue(res3["reverted"])
            self.assertTrue(res3["halt"])
            self.assertIn("app.py", res3["reverted_files"])
            self.assertIn("scratch_bad.py", res3["reverted_files"])

            # Verify tracked file reverted to HEAD and untracked target removed.
            self.assertEqual((ws / "app.py").read_text(encoding="utf-8"), original_app)
            self.assertFalse((ws / "scratch_bad.py").exists())
            self.assertFalse(hook_path.exists())

            dead_ends_after = state_store.read_dead_ends(ws)
            self.assertEqual(len(dead_ends_after), 2)
            self.assertEqual(dead_ends_after[-1]["status"], "reverted")


class TestEmptyTurnRecovery(unittest.TestCase):
    def test_empty_turn_1x_retry_then_halt_and_reset_on_ok(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_home = Path(td) / "state_home"
            run_id = "run-empty-01"

            r1 = loop_controller.handle_empty_turn(
                state_home=state_home,
                run_id=run_id,
                response_text="   \n",
                tool_calls=[],
            )
            self.assertEqual(r1["action"], "RETRY_COMPACT")
            self.assertFalse(r1["halt"])
            self.assertLessEqual(len(r1["retry_prompt"]), 400)
            self.assertLessEqual(math.ceil(len(r1["retry_prompt"]) / 4), 100)

            r2 = loop_controller.handle_empty_turn(
                state_home=state_home,
                run_id=run_id,
                response_text="",
                tool_calls=[],
            )
            self.assertEqual(r2["action"], "HALT_EMPTY_TURN")
            self.assertTrue(r2["halt"])

            # Non-empty turn resets empty_retries back to 0.
            r_ok = loop_controller.handle_empty_turn(
                state_home=state_home,
                run_id=run_id,
                response_text="",
                tool_calls=[{"name": "read_file", "args": {"path": "app.py"}}],
            )
            self.assertEqual(r_ok["action"], "OK")
            self.assertFalse(r_ok["halt"])

            r_again = loop_controller.handle_empty_turn(
                state_home=state_home,
                run_id=run_id,
                response_text="",
                tool_calls=[],
            )
            self.assertEqual(r_again["action"], "RETRY_COMPACT")
            self.assertFalse(r_again["halt"])


class TestE09CaseMetadata(unittest.TestCase):
    def test_e09_case_valid_and_clean(self) -> None:
        self.assertTrue(E09_PATH.is_file(), f"Missing {E09_PATH}")
        raw = E09_PATH.read_text(encoding="utf-8")
        self.assertEqual(scrubber.scrub_text(raw, env={}), raw)
        data = json.loads(raw)
        self.assertEqual(data["id"], "e09")
        self.assertEqual(data["phase"], 3)
        self.assertEqual(data["category"], "loop_breaker_watchdog")
        self.assertEqual(data["modes"], ["replay", "live"])
        self.assertIsInstance(data["spec"], dict)


if __name__ == "__main__":
    unittest.main()
