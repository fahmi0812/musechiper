#!/usr/bin/env python3
"""Unit tests for T2.1 Muse Cipher L1 state_store."""

from __future__ import annotations

import base64
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cipher.context_state import home_resolver, state_store  # noqa: E402
from cipher.verification import diff_guard  # noqa: E402


def _build_runtime_secrets() -> dict[str, str]:
    """Build synthetic secret samples dynamically at runtime (never raw literals in repo)."""
    ghp_prefix = "ghp" + "_"
    sk_prefix = "sk" + "-"
    akia_prefix = "AK" + "IA"
    jwt_hdr = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode("ascii").rstrip("=")
    jwt_pay = base64.urlsafe_b64encode(b'{"sub":"42","role":"tester"}').decode("ascii").rstrip("=")
    jwt_sig = "XyZ0123456789AbCdEfGhIjKlMnOpQrStUv"
    return {
        "ghp": ghp_prefix + ("A1b2C3d4E5" * 3),
        "sk": sk_prefix + "test9876543210ZYXWVU",
        "akia": akia_prefix + "IOSFODNN7EXAMPLE",
        "jwt": f"{jwt_hdr}.{jwt_pay}.{jwt_sig}",
    }


def _git_cmd(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        shell=False,
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )


def _valid_task_spec(*, taint_state: str = "clean", goal: str = "Fix budget check") -> dict:
    return {
        "schema_version": 1,
        "task_id": "T-20261127-01",
        "task_type": "bugfix",
        "goal": goal,
        "acceptance_criteria": [
            "run_budget.py rejects --budget <= 0 with exit code 2",
        ],
        "target_paths": ["scripts/run_budget.py"],
        "out_of_scope": ["config/limits.yaml"],
        "taint_state": taint_state,
        "updated_at": "2026-11-27T08:00:00Z",
    }


def _valid_data_schemas(*, taint_state: str = "clean") -> dict:
    return {
        "schema_version": 1,
        "task_id": "T-20261127-01",
        "taint_state": taint_state,
        "entities": {
            "budget_limits": {
                "steps": "int > 0",
                "cost_usd": "float >= 0",
            }
        },
        "invariants": ["cost_usd <= 0 in local_only mode"],
    }


def _valid_tool_configs(workspace: Path, *, taint_state: str = "clean") -> dict:
    return {
        "schema_version": 1,
        "workspace_root": str(workspace),
        "scratch_log_dir": ".tmp/run_logs",
        "test_cmds": {
            "fast": ["python3", "-P", "tests/test_budget_lifecycle.py"],
            "full": ["bash", "scripts/run_all_checks.sh", "."],
        },
        "sidechat_driver": "cli_subproc",
        "inference_backend": "replay_stub",
        "sidechat_max_active": 2,
        "taint_state": taint_state,
    }


def _valid_output_constraints(*, taint_state: str = "clean") -> dict:
    return {
        "schema_version": 1,
        "stdout_max_chars": 500,
        "require_source_id": True,
        "require_repro_for_bugfix": True,
        "allow_abstain": True,
        "verification_scope": "verified-local",
        "taint_state": taint_state,
        "negative_boundaries": ["Never write .git/**"],
    }


class TestStateStore(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_ctx = tempfile.TemporaryDirectory(prefix="cipher-l1-")
        self.tmp = Path(self.tmp_ctx.name)
        self.ws = self.tmp / "workspace with space"
        self.state_home = self.tmp / "state_home"
        self.ws.mkdir(parents=True, exist_ok=True)
        self.state_home.mkdir(parents=True, exist_ok=True)
        self.run_id = "run_l1_01"

    def tearDown(self) -> None:
        self.tmp_ctx.cleanup()

    def _init_git_workspace(self) -> None:
        _git_cmd(self.ws, "init", "-q", "-b", "main")
        _git_cmd(self.ws, "config", "user.email", "test@example.invalid")
        _git_cmd(self.ws, "config", "user.name", "tester")
        (self.ws / "README.md").write_text("seed\n", encoding="utf-8")
        _git_cmd(self.ws, "add", "README.md")
        _git_cmd(self.ws, "commit", "-q", "-m", "init")
        diff_guard.capture_diff_baseline(self.ws, self.state_home, self.run_id)

    def test_write_read_four_json_files_and_diff_baseline_refresh(self) -> None:
        self._init_git_workspace()

        payloads = {
            "task_spec.json": _valid_task_spec(),
            "data_schemas.json": _valid_data_schemas(),
            "tool_configs.json": _valid_tool_configs(self.ws),
            "output_constraints.json": _valid_output_constraints(),
        }

        for fname, obj in payloads.items():
            written = state_store.write_state_file(
                self.ws, fname, obj, state_home=self.state_home, run_id=self.run_id
            )
            fpath = state_store.state_dir(self.ws) / fname
            self.assertTrue(fpath.is_file())
            self.assertEqual(fpath.stat().st_mode & 0o777, 0o600)
            loaded = state_store.read_state_file(self.ws, fname)
            self.assertEqual(loaded, written)

        self.assertEqual(state_store.state_dir(self.ws).stat().st_mode & 0o777, 0o700)
        self.assertEqual(state_store.inspect_l1_taint(self.ws), (False, []))

        # diff_baseline.json must have been refreshed atomically -> no false reject
        dg = diff_guard.verify_and_enforce_diff(
            self.ws, self.state_home, self.run_id, unlocked=False
        )
        self.assertTrue(dg["ok"], dg)

    def test_non_git_workspace_writes_gracefully_without_baseline(self) -> None:
        out = state_store.write_state_file(
            self.ws,
            "task_spec.json",
            _valid_task_spec(),
            state_home=self.state_home,
            run_id=self.run_id,
        )
        self.assertEqual(out["task_id"], "T-20261127-01")
        self.assertFalse((self.state_home / "runs" / self.run_id / "diff_baseline.json").exists())

    def test_task_spec_rejects_forbidden_host_control_keys(self) -> None:
        for forbidden_key in (
            "repro_cmd_allowlist",
            "repro_cmd_sha256",
            "edge_probes",
            "verify_cmd_sha256",
            "passes",
        ):
            bad = _valid_task_spec()
            bad[forbidden_key] = {"primary": ["pytest"]}
            with self.assertRaises(ValueError, msg=f"Should reject {forbidden_key}"):
                state_store.write_state_file(
                    self.ws,
                    "task_spec.json",
                    bad,
                    state_home=self.state_home,
                    run_id=self.run_id,
                )

    def test_rejects_payload_exceeding_16kb(self) -> None:
        oversized = _valid_task_spec(goal="A" * 20000)
        with self.assertRaises(ValueError):
            state_store.write_state_file(
                self.ws,
                "task_spec.json",
                oversized,
                state_home=self.state_home,
                run_id=self.run_id,
            )

    def test_rejects_invalid_tool_configs_and_dead_ends_error_sig(self) -> None:
        bad_tc = _valid_tool_configs(self.ws)
        bad_tc["sidechat_max_active"] = 3
        with self.assertRaises(ValueError):
            state_store.write_state_file(
                self.ws,
                "tool_configs.json",
                bad_tc,
                state_home=self.state_home,
                run_id=self.run_id,
            )

        bad_tc_bool = _valid_tool_configs(self.ws)
        bad_tc_bool["sidechat_max_active"] = True
        with self.assertRaises(ValueError):
            state_store.write_state_file(
                self.ws,
                "tool_configs.json",
                bad_tc_bool,
                state_home=self.state_home,
                run_id=self.run_id,
            )

        bad_de = {
            "ts": "2026-11-27T08:05:12Z",
            "task_id": "T-20261127-01",
            "hypothesis": "Skip validation",
            "error_sig": "AssertionError without prefix",
            "attempt_count": 1,
            "status": "blocked",
            "taint_state": "clean",
        }
        with self.assertRaises(ValueError):
            state_store.append_dead_end(
                self.ws, bad_de, state_home=self.state_home, run_id=self.run_id
            )

        too_long_de = {
            "ts": "2026-11-27T08:05:12Z",
            "task_id": "T-20261127-01",
            "hypothesis": "Long error sig",
            "error_sig": "ERROR: " + ("x" * 200),
            "attempt_count": 1,
            "status": "blocked",
            "taint_state": "clean",
        }
        with self.assertRaises(ValueError):
            state_store.append_dead_end(
                self.ws, too_long_de, state_home=self.state_home, run_id=self.run_id
            )

    def test_dead_ends_caps_at_50_newest_and_computes_fingerprint(self) -> None:
        self._init_git_workspace()
        for idx in range(55):
            rec = state_store.append_dead_end(
                self.ws,
                {
                    "ts": "2026-11-27T08:05:12Z",
                    "task_id": "T-20261127-01",
                    "hypothesis": f"Attempt #{idx}",
                    "error_sig": f"ERROR: fail code {idx}",
                    "attempt_count": 1,
                    "status": "reverted" if idx % 2 else "blocked",
                    "taint_state": "clean",
                },
                state_home=self.state_home,
                run_id=self.run_id,
            )
            self.assertEqual(len(rec["fingerprint"]), 12)

        de_path = state_store.state_dir(self.ws) / "dead_ends.jsonl"
        lines = de_path.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 50)
        first = json.loads(lines[0])
        last = json.loads(lines[-1])
        self.assertEqual(first["hypothesis"], "Attempt #5")
        self.assertEqual(last["hypothesis"], "Attempt #54")
        self.assertEqual(
            last["fingerprint"],
            state_store.compute_fingerprint("Attempt #54", "ERROR: fail code 54"),
        )

        dg = diff_guard.verify_and_enforce_diff(
            self.ws, self.state_home, self.run_id, unlocked=False
        )
        self.assertTrue(dg["ok"], dg)

    def test_monotonic_sticky_taint_enforced_by_host(self) -> None:
        self._init_git_workspace()
        home_resolver.raise_taint(
            self.state_home,
            self.run_id,
            workspace=self.ws,
            reason="external web fetch",
            source="fetch_web",
        )

        written = state_store.write_state_file(
            self.ws,
            "task_spec.json",
            _valid_task_spec(taint_state="clean"),
            state_home=self.state_home,
            run_id=self.run_id,
        )
        self.assertEqual(written["taint_state"], "tainted_external")

        de_written = state_store.append_dead_end(
            self.ws,
            {
                "ts": "2026-11-27T08:10:00Z",
                "task_id": "T-20261127-01",
                "hypothesis": "Try clean override",
                "error_sig": "ERROR: still tainted",
                "attempt_count": 1,
                "status": "blocked",
                "taint_state": "clean",
            },
            state_home=self.state_home,
            run_id=self.run_id,
        )
        self.assertEqual(de_written["taint_state"], "tainted_external")

        tainted, files = state_store.inspect_l1_taint(self.ws)
        self.assertTrue(tainted)
        self.assertEqual(files, ["task_spec.json", "dead_ends.jsonl"])

    def test_scrubs_runtime_secrets_and_preserves_ulid(self) -> None:
        sec = _build_runtime_secrets()
        ulid = "01JDPZ8M9N3K5V7W9X2Y4Z6A8B"

        ts_written = state_store.write_state_file(
            self.ws,
            "task_spec.json",
            _valid_task_spec(
                goal=f"Rotate token {sec['ghp']} and {sec['sk']} for run {ulid}"
            ),
            state_home=self.state_home,
            run_id=self.run_id,
        )
        self.assertNotIn(sec["ghp"], ts_written["goal"])
        self.assertNotIn(sec["sk"], ts_written["goal"])
        self.assertIn("[REDACTED:secret]", ts_written["goal"])
        self.assertIn(ulid, ts_written["goal"])

        de_written = state_store.append_dead_end(
            self.ws,
            {
                "ts": "2026-11-27T08:12:00Z",
                "task_id": ulid,
                "hypothesis": f"Used {sec['akia']} and {sec['jwt']} on {ulid}",
                "error_sig": "ERROR: auth failed 401",
                "attempt_count": 1,
                "status": "blocked",
                "taint_state": "clean",
            },
            state_home=self.state_home,
            run_id=self.run_id,
        )
        self.assertNotIn(sec["akia"], de_written["hypothesis"])
        self.assertNotIn(sec["jwt"], de_written["hypothesis"])
        self.assertIn("[REDACTED:secret]", de_written["hypothesis"])
        self.assertIn(ulid, de_written["hypothesis"])
        self.assertEqual(de_written["task_id"], ulid)

    def test_build_clean_turn_context_clears_raw_cot(self) -> None:
        state_store.write_state_file(
            self.ws,
            "task_spec.json",
            _valid_task_spec(),
            state_home=self.state_home,
            run_id=self.run_id,
        )
        state_store.write_state_file(
            self.ws,
            "data_schemas.json",
            _valid_data_schemas(),
            state_home=self.state_home,
            run_id=self.run_id,
        )
        state_store.write_state_file(
            self.ws,
            "tool_configs.json",
            _valid_tool_configs(self.ws),
            state_home=self.state_home,
            run_id=self.run_id,
        )
        state_store.write_state_file(
            self.ws,
            "output_constraints.json",
            _valid_output_constraints(),
            state_home=self.state_home,
            run_id=self.run_id,
        )
        for i in range(12):
            state_store.append_dead_end(
                self.ws,
                {
                    "ts": "2026-11-27T08:15:00Z",
                    "task_id": "T-20261127-01",
                    "hypothesis": f"Hypothesis {i}",
                    "error_sig": f"ERROR: err {i}",
                    "attempt_count": 1,
                    "status": "blocked",
                    "taint_state": "clean",
                },
                state_home=self.state_home,
                run_id=self.run_id,
            )

        # Even if a raw CoT key was injected into an L1 file on disk, CoT clearing strips it
        ts_path = state_store.state_dir(self.ws) / "task_spec.json"
        raw_ts = json.loads(ts_path.read_text(encoding="utf-8"))
        raw_ts["cot"] = "long raw chain of thought"
        raw_ts["thinking"] = "internal reasoning trace"
        ts_path.write_text(json.dumps(raw_ts, indent=2) + "\n", encoding="utf-8")

        ctx = state_store.build_clean_turn_context(self.ws, max_dead_ends=5)
        self.assertEqual(ctx["task_spec"]["task_id"], "T-20261127-01")
        self.assertNotIn("cot", ctx["task_spec"])
        self.assertNotIn("thinking", ctx["task_spec"])
        self.assertIsNotNone(ctx["data_schemas"])
        self.assertIsNotNone(ctx["tool_configs"])
        self.assertIsNotNone(ctx["output_constraints"])
        self.assertEqual(ctx["dead_ends_total"], 12)
        self.assertEqual(len(ctx["dead_ends"]), 5)
        self.assertEqual(ctx["dead_ends"][0]["hypothesis"], "Hypothesis 7")
        self.assertEqual(ctx["dead_ends"][-1]["hypothesis"], "Hypothesis 11")
        self.assertFalse(ctx["tainted"])
        self.assertEqual(ctx["tainted_files"], [])


if __name__ == "__main__":
    unittest.main()
