#!/usr/bin/env python3
"""Unit tests for T4.3: decision_log.py v3 (29 cols), atomic migration, scrubber, fallback, setup."""

from __future__ import annotations

import importlib.util
import io
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

import decision_log  # noqa: E402


EXPECTED_V3_COLUMNS = [
    "run_id", "started_at", "ended_at", "state_reached", "axis_target",
    "hypothesis", "action_class", "critique_tier", "checker_cmd",
    "commit_before", "commit_after", "C_before", "C_after", "K_before",
    "K_after", "eval_manifest_sha256", "heldout_score", "critic_verdicts",
    "outcome", "budget_steps", "budget_minutes", "budget_usd", "note",
    "verification_scope", "tier_used", "sidechat_count",
    "abstained", "false_abstention", "false_edit",
]


def _clean_env(tmp_home: Path, state_home: Path | None = None) -> dict[str, str]:
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    env.pop("MUSE_CIPHER_HOME", None)
    env.pop("MUSE_RSI_HOME", None)
    env["HOME"] = str(tmp_home)
    if state_home is not None:
        env["MUSE_CIPHER_HOME"] = str(state_home)
    return env


def _write_tsv(path: Path, columns: list[str], rows: list[list[str]]) -> None:
    lines = ["\t".join(columns)]
    for row in rows:
        lines.append("\t".join(row))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


class DecisionLogV3Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_ctx = tempfile.TemporaryDirectory(prefix="decision-v3-")
        self.tmp = Path(self.tmp_ctx.name)
        self.script = ROOT / "scripts" / "decision_log.py"

    def tearDown(self) -> None:
        self.tmp_ctx.cleanup()

    def test_schema_version_detection(self) -> None:
        self.assertEqual(len(decision_log.COLUMNS_V3), 29)
        self.assertEqual(decision_log.COLUMNS_V3, EXPECTED_V3_COLUMNS)
        self.assertEqual(decision_log._schema_version(decision_log.COLUMNS_V1), "v1")
        self.assertEqual(decision_log._schema_version(decision_log.COLUMNS_V2), "v2")
        self.assertEqual(decision_log._schema_version(decision_log.COLUMNS_V3), "v3")
        self.assertEqual(decision_log._schema_version(None), "unknown")
        self.assertEqual(decision_log._schema_version([]), "unknown")
        self.assertEqual(decision_log._schema_version(["run_id", "started_at"]), "unknown")

    def test_cmd_cycle_creates_v3_header_scrubs_secrets_and_strips_controls(self) -> None:
        state_home = self.tmp / "state_home"
        state_home.mkdir()
        env = _clean_env(self.tmp, state_home)
        runtime_secret = f"dyn-runtime-val-{os.getpid()}-9876543210"
        env["MUSE_TEST_RUNTIME_TOKEN"] = runtime_secret

        dirty_note = (
            f"alpha\tbeta\r\ngamma\u2028delta\u2029epsilon "
            f"tok={runtime_secret} loc=Asia/Jakarta"
        )
        proc = subprocess.run(
            [
                sys.executable, "-I", str(self.script),
                "cycle",
                "--run-id", "run-v3-001",
                "--started-at", "2026-11-27T10:00:00Z",
                "--ended-at", "2026-11-27T10:01:00Z",
                "--axis-target", "C",
                "--action-class", "A2",
                "--critique-tier", "T2",
                "--outcome", "accepted",
                "--verification-scope", "verified-local",
                "--tier-used", "R2",
                "--sidechat-count", "3",
                "--abstained", "0",
                "--false-abstention", "false",
                "--false-edit", "false",
                "--note", dirty_note,
            ],
            cwd=str(self.tmp),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        out_file = state_home / "decision.tsv"
        self.assertTrue(out_file.is_file())
        lines = out_file.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 2)
        header = lines[0].split("\t")
        cells = lines[1].split("\t")
        self.assertEqual(header, EXPECTED_V3_COLUMNS)
        self.assertEqual(len(cells), 29)

        row = dict(zip(header, cells))
        self.assertEqual(row["run_id"], "run-v3-001")
        self.assertEqual(row["outcome"], "accepted")
        self.assertEqual(row["verification_scope"], "verified-local")
        self.assertEqual(row["tier_used"], "R2")
        self.assertEqual(row["sidechat_count"], "3")
        self.assertEqual(row["abstained"], "0")
        self.assertEqual(row["false_abstention"], "false")
        self.assertEqual(row["false_edit"], "false")

        note_val = row["note"]
        self.assertNotIn(runtime_secret, note_val)
        self.assertIn("[REDACTED:secret]", note_val)
        self.assertNotIn("Asia/Jakarta", note_val)
        self.assertIn("[REDACTED:location]", note_val)
        for ch in ("\t", "\r", "\n", "\x00", "\u2028", "\u2029"):
            self.assertNotIn(ch, lines[1] if ch != "\t" else note_val)

        # Also test embedded NUL (\x00) + line separators via cmd_cycle in-process
        nul_args = type(
            "Args",
            (),
            {
                "run_id": "run-v3-nul",
                "started_at": "2026-11-27T10:02:00Z",
                "ended_at": "2026-11-27T10:03:00Z",
                "state_reached": "REPORT",
                "axis_target": "C",
                "hypothesis": "h\x00i\u2028j\u2029k",
                "action_class": "A1",
                "critique_tier": "T1",
                "checker_cmd": "",
                "commit_before": "",
                "commit_after": "",
                "C_before": "",
                "C_after": "",
                "K_before": "",
                "K_after": "",
                "eval_manifest_sha256": "",
                "heldout_score": "",
                "critic_verdicts": "",
                "outcome": "empty",
                "budget_steps": "1",
                "budget_minutes": "0.1",
                "budget_usd": "0",
                "note": "nul\x00byte\r\n\tcheck",
                "verification_scope": "unverified",
                "tier_used": "R0",
                "sidechat_count": "0",
                "abstained": "0",
                "false_abstention": "n/a",
                "false_edit": "n/a",
                "file": str(out_file),
            },
        )()
        with redirect_stdout(io.StringIO()):
            rc_nul = decision_log.cmd_cycle(nul_args)
        self.assertEqual(rc_nul, 0)
        raw_after = out_file.read_text(encoding="utf-8")
        self.assertNotIn("\x00", raw_after)
        self.assertNotIn("\u2028", raw_after)
        self.assertNotIn("\u2029", raw_after)
        self.assertNotIn("\r", raw_after)
        _, rows_after = decision_log._read_rows(out_file)
        self.assertEqual(len(rows_after), 2)
        self.assertEqual(rows_after[1]["hypothesis"], "h i j k")
        self.assertEqual(rows_after[1]["note"], "nul byte   check")

    def test_cmd_cycle_rejects_v2_and_v1_files_with_exit_2(self) -> None:
        env = _clean_env(self.tmp, self.tmp / "state")
        v2_file = self.tmp / "v2.tsv"
        _write_tsv(
            v2_file,
            decision_log.COLUMNS_V2,
            [["r1", "2026-11-27T00:00:00Z"] + [""] * 16 + ["accepted", "1", "0.1", "0", "old v2"]],
        )
        before_v2 = v2_file.read_text(encoding="utf-8")
        proc_v2 = subprocess.run(
            [
                sys.executable, "-I", str(self.script),
                "cycle", "--run-id", "r2", "--outcome", "empty", "--file", str(v2_file),
            ],
            cwd=str(self.tmp),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_v2.returncode, 2, proc_v2.stdout + proc_v2.stderr)
        self.assertEqual(v2_file.read_text(encoding="utf-8"), before_v2)

        v1_file = self.tmp / "v1.tsv"
        _write_tsv(
            v1_file,
            decision_log.COLUMNS_V1,
            [["2026-11-27T00:00:00Z", "t1", "d1", "o1", "e1", "succeeded", "0.9", "yes"]],
        )
        before_v1 = v1_file.read_text(encoding="utf-8")
        proc_v1 = subprocess.run(
            [
                sys.executable, "-I", str(self.script),
                "cycle", "--run-id", "r3", "--outcome", "empty", "--file", str(v1_file),
            ],
            cwd=str(self.tmp),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_v1.returncode, 2, proc_v1.stdout + proc_v1.stderr)
        self.assertEqual(v1_file.read_text(encoding="utf-8"), before_v1)

    def test_cmd_cycle_validates_new_v3_flags_exit_2(self) -> None:
        target = self.tmp / "val.tsv"
        base_args = {
            "run_id": "val-1",
            "started_at": "2026-11-27T00:00:00Z",
            "ended_at": "2026-11-27T00:00:01Z",
            "state_reached": "REPORT",
            "axis_target": "C",
            "hypothesis": "h",
            "action_class": "A1",
            "critique_tier": "T1",
            "checker_cmd": "",
            "commit_before": "",
            "commit_after": "",
            "C_before": "",
            "C_after": "",
            "K_before": "",
            "K_after": "",
            "eval_manifest_sha256": "",
            "heldout_score": "",
            "critic_verdicts": "",
            "outcome": "empty",
            "budget_steps": "1",
            "budget_minutes": "0.1",
            "budget_usd": "0",
            "note": "n",
            "verification_scope": "unverified",
            "tier_used": "unknown",
            "sidechat_count": "0",
            "abstained": "0",
            "false_abstention": "n/a",
            "false_edit": "n/a",
            "file": str(target),
        }
        bad_cases = [
            ("verification_scope", "bogus"),
            ("tier_used", "T2"),
            ("sidechat_count", "-1"),
            ("sidechat_count", "abc"),
            ("abstained", "yes"),
            ("false_abstention", "maybe"),
            ("false_edit", "1"),
        ]
        for key, val in bad_cases:
            ns_dict = dict(base_args)
            ns_dict[key] = val
            ns = type("Args", (), ns_dict)()
            buf = io.StringIO()
            with redirect_stderr(buf):
                rc = decision_log.cmd_cycle(ns)
            self.assertEqual(rc, 2, f"expected exit 2 for {key}={val!r}")
        self.assertFalse(target.exists())

    def test_migrate_v2_to_v3_atomic_backup_and_idempotent(self) -> None:
        state_home = self.tmp / "state_v2"
        state_home.mkdir()
        tsv = state_home / "decision.tsv"
        v2_row = [
            "hist-001", "2026-11-26T01:00:00Z", "2026-11-26T01:02:00Z", "REPORT", "K",
            "historic fix", "A2", "T1", "pytest", "abc1234", "def5678",
            "100", "101", "99", "99", "", "", "T1=ok",
            "accepted", "5", "2.0", "0", "historical row",
        ]
        _write_tsv(tsv, decision_log.COLUMNS_V2, [v2_row])
        original_bytes = tsv.read_bytes()

        env = _clean_env(self.tmp, state_home)
        p1 = subprocess.run(
            [sys.executable, "-I", str(self.script), "migrate", "--to", "v3"],
            cwd=str(self.tmp),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p1.returncode, 0, p1.stdout + p1.stderr)

        bak = state_home / "decision.v2.bak.tsv"
        self.assertTrue(bak.is_file())
        self.assertEqual(bak.read_bytes(), original_bytes)

        cols, rows = decision_log._read_rows(tsv)
        self.assertEqual(decision_log._schema_version(cols), "v3")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["run_id"], "hist-001")
        self.assertEqual(rows[0]["outcome"], "accepted")
        self.assertEqual(rows[0]["verification_scope"], "unverified")
        self.assertEqual(rows[0]["tier_used"], "unknown")
        self.assertEqual(rows[0]["sidechat_count"], "0")
        self.assertEqual(rows[0]["abstained"], "0")
        self.assertEqual(rows[0]["false_abstention"], "n/a")
        self.assertEqual(rows[0]["false_edit"], "n/a")

        # Run a second time: must be idempotent and never overwrite backup
        migrated_bytes = tsv.read_bytes()
        bak_mtime_ns = bak.stat().st_mtime_ns
        p2 = subprocess.run(
            [sys.executable, "-I", str(self.script), "migrate", "--to", "v3"],
            cwd=str(self.tmp),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p2.returncode, 0, p2.stdout + p2.stderr)
        self.assertEqual(tsv.read_bytes(), migrated_bytes)
        self.assertEqual(bak.read_bytes(), original_bytes)
        self.assertEqual(bak.stat().st_mtime_ns, bak_mtime_ns)

        # Now cmd_cycle must append cleanly to migrated v3 file
        p3 = subprocess.run(
            [
                sys.executable, "-I", str(self.script),
                "cycle", "--run-id", "post-mig-002", "--outcome", "empty", "--file", str(tsv),
            ],
            cwd=str(self.tmp),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p3.returncode, 0, p3.stdout + p3.stderr)
        _, rows_after = decision_log._read_rows(tsv)
        self.assertEqual(len(rows_after), 2)
        self.assertEqual(rows_after[1]["run_id"], "post-mig-002")

    def test_migrate_v1_to_v2_to_v3_chain_creates_v1_backup(self) -> None:
        tsv = self.tmp / "decision.tsv"
        _write_tsv(
            tsv,
            decision_log.COLUMNS_V1,
            [
                ["2026-11-20T00:00:00Z", "upgrade parser", "use stdlib", "a|b", "tests ok", "succeeded", "0.95", "yes"],
                ["2026-11-21T00:00:00Z", "fix bug", "patch x", "x|y", "repro", "failed", "0.70", "yes"],
            ],
        )
        original_bytes = tsv.read_bytes()
        env = _clean_env(self.tmp, self.tmp)
        proc = subprocess.run(
            [sys.executable, "-I", str(self.script), "migrate", "--to", "v3", "--file", str(tsv)],
            cwd=str(self.tmp),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        bak1 = self.tmp / "decision.v1.bak.tsv"
        self.assertTrue(bak1.is_file())
        self.assertEqual(bak1.read_bytes(), original_bytes)

        cols, rows = decision_log._read_rows(tsv)
        self.assertEqual(decision_log._schema_version(cols), "v3")
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["hypothesis"], "upgrade parser")
        self.assertEqual(rows[0]["outcome"], "accepted")
        self.assertEqual(rows[1]["outcome"], "reverted")
        for r in rows:
            self.assertEqual(r["verification_scope"], "unverified")
            self.assertEqual(r["tier_used"], "unknown")
            self.assertEqual(r["sidechat_count"], "0")
            self.assertEqual(r["abstained"], "0")
            self.assertEqual(r["false_abstention"], "n/a")
            self.assertEqual(r["false_edit"], "n/a")

    def test_migrate_missing_file_initializes_empty_v3(self) -> None:
        missing = self.tmp / "fresh" / "decision.tsv"
        env = _clean_env(self.tmp, self.tmp / "fresh")
        proc = subprocess.run(
            [sys.executable, "-I", str(self.script), "migrate", "--to", "v3", "--file", str(missing)],
            cwd=str(self.tmp),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(missing.is_file())
        cols, rows = decision_log._read_rows(missing)
        self.assertEqual(decision_log._schema_version(cols), "v3")
        self.assertEqual(rows, [])

    def test_report_and_green_streak_accept_both_v2_and_v3(self) -> None:
        v2_file = self.tmp / "log_v2.tsv"
        _write_tsv(
            v2_file,
            decision_log.COLUMNS_V2,
            [
                ["r1", "2026-11-25T00:00:00Z"] + [""] * 16 + ["accepted", "1", "0.1", "0", "ok1"],
                ["r2", "2026-11-25T01:00:00Z"] + [""] * 16 + ["empty", "1", "0.1", "0", "ok2"],
                ["r3", "2026-11-25T02:00:00Z"] + [""] * 16 + ["accepted", "1", "0.1", "0", "ok3"],
            ],
        )
        v3_file = self.tmp / "log_v3.tsv"
        _write_tsv(
            v3_file,
            decision_log.COLUMNS_V3,
            [
                ["r1", "2026-11-27T00:00:00Z"] + [""] * 16 + ["accepted", "1", "0.1", "0", "ok1", "verified-local", "R2", "0", "0", "false", "false"],
                ["r2", "2026-11-27T01:00:00Z"] + [""] * 16 + ["empty", "1", "0.1", "0", "ok2", "unverified", "R0", "0", "0", "n/a", "n/a"],
                ["r3", "2026-11-27T02:00:00Z"] + [""] * 16 + ["accepted", "1", "0.1", "0", "ok3", "verified-local", "R1", "1", "0", "false", "false"],
            ],
        )

        for expected_schema, path in (("schema=v2", v2_file), ("schema=v3", v3_file)):
            rep_out = io.StringIO()
            with redirect_stdout(rep_out):
                rc_rep = decision_log.cmd_report(type("Args", (), {"file": str(path), "n": 5})())
            self.assertEqual(rc_rep, 0)
            self.assertIn(expected_schema, rep_out.getvalue())
            self.assertIn("rows=3", rep_out.getvalue())

            gs_out = io.StringIO()
            with redirect_stdout(gs_out):
                rc_gs = decision_log.cmd_green_streak(type("Args", (), {"file": str(path)})())
            self.assertEqual(rc_gs, 0)
            self.assertIn("3 consecutive green cycle(s) (PASS)", gs_out.getvalue())

    def test_sandbox_without_cipher_fallback_works_and_isolates_imports(self) -> None:
        sandbox = self.tmp / "sandbox"
        (sandbox / "scripts").mkdir(parents=True)
        shutil.copy2(self.script, sandbox / "scripts" / "decision_log.py")
        state_home = self.tmp / "sandbox_state"
        env = _clean_env(self.tmp, state_home)

        probe = """
import pathlib, sys
sandbox = pathlib.Path(sys.argv[1])
sys.path.insert(0, str(sandbox / 'scripts'))
import decision_log
assert 'cipher' not in sys.modules, 'cipher should not be imported when absent'
p = decision_log._default_dir() / 'decision.tsv'
rc = decision_log.main_rc if hasattr(decision_log, 'main_rc') else None
assert decision_log._clean('a\\tb\\nc\\r\\x00\\u2028\\u2029d') == 'a b c  d' or '\\t' not in decision_log._clean('a\\tb\\nc')
print(str(p))
"""
        proc = subprocess.run(
            [sys.executable, "-I", "-c", probe, str(sandbox)],
            cwd=str(self.tmp),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(proc.stdout.strip(), str(state_home / "decision.tsv"))

        # Run cycle and migrate in sandbox without cipher/
        sandbox_script = sandbox / "scripts" / "decision_log.py"
        v2_path = state_home / "decision.tsv"
        state_home.mkdir(parents=True, exist_ok=True)
        _write_tsv(
            v2_path,
            decision_log.COLUMNS_V2,
            [["sb-1", "2026-11-26T00:00:00Z"] + [""] * 16 + ["accepted", "1", "0.1", "0", "sb"]],
        )
        mig = subprocess.run(
            [sys.executable, "-I", str(sandbox_script), "migrate", "--to", "v3"],
            cwd=str(self.tmp),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(mig.returncode, 0, mig.stdout + mig.stderr)
        self.assertTrue((state_home / "decision.v2.bak.tsv").is_file())

        cyc = subprocess.run(
            [
                sys.executable, "-I", str(sandbox_script),
                "cycle", "--run-id", "sb-2", "--outcome", "empty",
                "--note", "line1\tline2\r\nline3\u2028line4\u2029end",
            ],
            cwd=str(self.tmp),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(cyc.returncode, 0, cyc.stdout + cyc.stderr)
        lines = v2_path.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 3)
        self.assertEqual(len(lines[0].split("\t")), 29)
        self.assertEqual(len(lines[2].split("\t")), 29)

    def test_setup_migrate_decision_log_v3_idempotent_and_safe_on_clean_home(self) -> None:
        spec = importlib.util.spec_from_file_location(
            "muse_setup_v3_test", ROOT / "setup" / "setup.py"
        )
        setup_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(setup_mod)

        clean_home = self.tmp / "clean_home"
        clean_home.mkdir()
        clean_state = clean_home / ".muse-rsi"
        # Clean home: no decision.tsv exists -> skipped, nothing created
        with mock.patch.dict(os.environ, _clean_env(clean_home, None), clear=True):
            res_clean = setup_mod.migrate_decision_log_v3(ROOT, clean_home, dry=False)
        self.assertIn("skipped", res_clean)
        self.assertFalse((clean_state / "decision.tsv").exists())

        # Existing v2 decision.tsv -> migrated to v3 with immutable v2 backup
        clean_state.mkdir(parents=True)
        tsv = clean_state / "decision.tsv"
        _write_tsv(
            tsv,
            decision_log.COLUMNS_V2,
            [["setup-1", "2026-11-26T00:00:00Z"] + [""] * 16 + ["accepted", "1", "0.1", "0", "via setup"]],
        )
        with mock.patch.dict(os.environ, _clean_env(clean_home, clean_state), clear=True):
            out_buf = io.StringIO()
            with redirect_stdout(out_buf):
                res_mig = setup_mod.migrate_decision_log_v3(ROOT, clean_home, dry=False)
            self.assertIn("migrated", res_mig)
            cols, rows = decision_log._read_rows(tsv)
            self.assertEqual(decision_log._schema_version(cols), "v3")
            self.assertEqual(rows[0]["tier_used"], "unknown")
            self.assertTrue((clean_state / "decision.v2.bak.tsv").is_file())

            # Idempotent second call
            with redirect_stdout(out_buf):
                res_idem = setup_mod.migrate_decision_log_v3(ROOT, clean_home, dry=False)
            self.assertIn("already v3", res_idem)


if __name__ == "__main__":
    unittest.main(verbosity=1)
