#!/usr/bin/env python3
"""Unit tests for T1.1b: home_resolver integration, inline fallback, stop_cycle flags, and _stop_active."""

from __future__ import annotations

import importlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from cipher.context_state import home_resolver  # noqa: E402

SCRIPT_NAMES = ("rsi_cycle", "stop_cycle", "run_budget", "decision_log", "trust")


def _clean_env(tmp_home: Path, cipher_home: Path | None = None, rsi_home: Path | None = None) -> dict[str, str]:
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    env.pop("MUSE_CIPHER_HOME", None)
    env.pop("MUSE_RSI_HOME", None)
    env["HOME"] = str(tmp_home)
    if cipher_home is not None:
        env["MUSE_CIPHER_HOME"] = str(cipher_home)
    if rsi_home is not None:
        env["MUSE_RSI_HOME"] = str(rsi_home)
    return env


class TestScriptImportsWithCipher(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_ctx = tempfile.TemporaryDirectory(prefix="cipher-scripts-")
        self.tmp = Path(self.tmp_ctx.name)

    def tearDown(self) -> None:
        self.tmp_ctx.cleanup()

    def test_all_five_scripts_import_and_resolve_with_cipher_present(self) -> None:
        probe_code = """
import json, os, sys
from pathlib import Path
repo = Path(sys.argv[1])
sys.path.insert(0, str(repo))
sys.path.insert(0, str(repo / 'scripts'))
import rsi_cycle, stop_cycle, run_budget, decision_log, trust
from cipher.context_state import home_resolver
assert rsi_cycle.resolve_state_home is home_resolver.resolve_state_home
assert stop_cycle.resolve_state_home is home_resolver.resolve_state_home
assert run_budget.resolve_state_home is home_resolver.resolve_state_home
assert decision_log.resolve_state_home is home_resolver.resolve_state_home
assert trust.resolve_state_home is home_resolver.resolve_state_home
print(json.dumps({
    'expected': str(home_resolver.resolve_state_home()),
    'rsi_cycle': str(rsi_cycle._home()),
    'stop_cycle': str(stop_cycle.resolve_state_home()),
    'run_budget': str(run_budget._default_file()),
    'decision_log': str(decision_log._default_dir()),
    'trust': str(trust._default_ledger_path()),
    'veto_window_hours': rsi_cycle.DEFAULT_AUTONOMY['veto_window_hours'],
    'max_auto_merges_per_day': rsi_cycle.DEFAULT_AUTONOMY['max_auto_merges_per_day'],
}))
"""
        cases = [
            (self.tmp / "c_home", self.tmp / "r_home", str(self.tmp / "c_home")),
            (None, self.tmp / "r_home", str(self.tmp / "r_home")),
            (None, None, str(self.tmp / ".muse-rsi")),
        ]
        for c_home, r_home, expected in cases:
            env = _clean_env(self.tmp, c_home, r_home)
            proc = subprocess.run(
                [sys.executable, "-P", "-c", probe_code, str(ROOT)],
                cwd=str(self.tmp),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            data = json.loads(proc.stdout)
            self.assertEqual(data["expected"], expected)
            self.assertEqual(data["rsi_cycle"], expected)
            self.assertEqual(data["stop_cycle"], expected)
            self.assertEqual(data["run_budget"], str(Path(expected) / "budget.json"))
            self.assertEqual(data["decision_log"], expected)
            self.assertEqual(data["trust"], str(Path(expected) / "trust_ledger.json"))
            self.assertEqual(data["veto_window_hours"], 2)
            self.assertEqual(data["max_auto_merges_per_day"], 20)


class TestScriptInlineFallbackWithoutCipher(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_ctx = tempfile.TemporaryDirectory(prefix="cipher-nocipher-")
        self.tmp = Path(self.tmp_ctx.name)
        self.sandbox = self.tmp / "sandbox"
        (self.sandbox / "scripts").mkdir(parents=True)
        for name in (*SCRIPT_NAMES, "scorecard"):
            shutil.copy2(ROOT / "scripts" / f"{name}.py", self.sandbox / "scripts" / f"{name}.py")
        # Intentionally NO cipher/ directory in self.sandbox

    def tearDown(self) -> None:
        self.tmp_ctx.cleanup()

    def test_inline_fallback_matches_home_resolver_identically(self) -> None:
        probe_code = """
import json, sys
from pathlib import Path
sandbox = Path(sys.argv[1])
sys.path.insert(0, str(sandbox / 'scripts'))
import rsi_cycle, stop_cycle, run_budget, decision_log, trust
assert 'cipher' not in sys.modules, 'cipher unexpectedly imported in isolated sandbox'
print(json.dumps({
    'rsi_cycle': str(rsi_cycle._home()),
    'stop_cycle': str(stop_cycle.resolve_state_home()),
    'stop_files': [str(p) for p in stop_cycle.stop_files_to_check()],
    'directives_files': [str(p) for p in stop_cycle.directives_files_to_check()],
    'run_budget': str(run_budget._default_file()),
    'decision_log': str(decision_log._default_dir()),
    'trust': str(trust._default_ledger_path()),
}))
"""
        cases = [
            (self.tmp / "c_home", self.tmp / "r_home"),
            (None, self.tmp / "r_home"),
            (None, None),
        ]
        for c_home, r_home in cases:
            env = _clean_env(self.tmp, c_home, r_home)
            proc = subprocess.run(
                [sys.executable, "-P", "-c", probe_code, str(self.sandbox)],
                cwd=str(self.tmp),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            got = json.loads(proc.stdout)

            # Compare against canonical cipher.context_state.home_resolver with identical env
            with mock.patch.object(Path, "home", return_value=self.tmp):
                expected_home = str(home_resolver.resolve_state_home(env))
                expected_stops = [str(p) for p in home_resolver.stop_files_to_check(env)]
                expected_dirs = [str(p) for p in home_resolver.directives_files_to_check(env)]

            self.assertEqual(got["rsi_cycle"], expected_home)
            self.assertEqual(got["stop_cycle"], expected_home)
            self.assertEqual(got["stop_files"], expected_stops)
            self.assertEqual(got["directives_files"], expected_dirs)
            self.assertEqual(got["run_budget"], str(Path(expected_home) / "budget.json"))
            self.assertEqual(got["decision_log"], expected_home)
            self.assertEqual(got["trust"], str(Path(expected_home) / "trust_ledger.json"))

    def test_sandbox_without_cipher_stop_active_detects_default_home(self) -> None:
        c_home = self.tmp / "cipher_home"
        r_home = self.tmp / "rsi_home"
        default_home = self.tmp / ".muse-rsi"
        for d in (c_home, r_home, default_home):
            d.mkdir(parents=True, exist_ok=True)
        (default_home / "STOP").write_text("legacy stop\n", encoding="utf-8")

        env = _clean_env(self.tmp, c_home, r_home)
        code = """
import sys
from pathlib import Path
sandbox = Path(sys.argv[1])
sys.path.insert(0, str(sandbox / 'scripts'))
import rsi_cycle
assert 'cipher' not in sys.modules
res = rsi_cycle._stop_active()
assert res and '.muse-rsi/STOP' in res, f'unexpected: {res!r}'
print(res)
"""
        proc = subprocess.run(
            [sys.executable, "-P", "-c", code, str(self.sandbox)],
            cwd=str(self.tmp),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("STOP", proc.stdout)


class TestStopCycleAndRsiStopActive(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_ctx = tempfile.TemporaryDirectory(prefix="cipher-stop-")
        self.tmp = Path(self.tmp_ctx.name)
        self.cipher_home = self.tmp / "cipher_home"
        self.rsi_home = self.tmp / "rsi_home"
        self.default_home = self.tmp / ".muse-rsi"
        for d in (self.cipher_home, self.rsi_home, self.default_home):
            d.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        self.tmp_ctx.cleanup()

    def test_stop_cycle_reason_status_clear_across_three_locations(self) -> None:
        stop_script = str(ROOT / "scripts" / "stop_cycle.py")
        env = _clean_env(self.tmp, self.cipher_home, self.rsi_home)

        # 1. Existing --reason invocation remains 100% intact and writes to $STATE_HOME
        r_write = subprocess.run(
            [sys.executable, "-P", stop_script, "--reason", "operator pause"],
            cwd=str(self.tmp),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r_write.returncode, 0, r_write.stdout + r_write.stderr)
        self.assertTrue((self.cipher_home / "STOP").is_file())
        self.assertIn("operator pause", (self.cipher_home / "STOP").read_text(encoding="utf-8"))

        # Plant STOP in the other two locations as well
        (self.rsi_home / "STOP").write_text("rsi stop\n", encoding="utf-8")
        (self.default_home / "STOP").write_text("default stop\n", encoding="utf-8")

        # 2. --status inspects and reports all 3 locations
        r_status = subprocess.run(
            [sys.executable, "-P", stop_script, "--status"],
            cwd=str(self.tmp),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r_status.returncode, 0, r_status.stdout + r_status.stderr)
        self.assertIn(str(self.cipher_home / "STOP"), r_status.stdout)
        self.assertIn(str(self.rsi_home / "STOP"), r_status.stdout)
        self.assertIn(str(self.default_home / "STOP"), r_status.stdout)
        self.assertIn("Overall STOP status: ACTIVE", r_status.stdout)

        # 3. --clear removes STOP files in all 3 locations and reports each removed path
        r_clear = subprocess.run(
            [sys.executable, "-P", stop_script, "--clear"],
            cwd=str(self.tmp),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r_clear.returncode, 0, r_clear.stdout + r_clear.stderr)
        self.assertFalse((self.cipher_home / "STOP").exists())
        self.assertFalse((self.rsi_home / "STOP").exists())
        self.assertFalse((self.default_home / "STOP").exists())
        self.assertIn(str(self.cipher_home / "STOP"), r_clear.stdout)
        self.assertIn(str(self.rsi_home / "STOP"), r_clear.stdout)
        self.assertIn(str(self.default_home / "STOP"), r_clear.stdout)

        # 4. --status after --clear reports CLEAR (unless directives.yaml has active STOP)
        r_status2 = subprocess.run(
            [sys.executable, "-P", stop_script, "--status"],
            cwd=str(self.tmp),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r_status2.returncode, 0, r_status2.stdout + r_status2.stderr)
        self.assertIn("Overall STOP status: CLEAR", r_status2.stdout)

        # 5. directives.yaml STOP active is also reported by --status
        (self.default_home / "directives.yaml").write_text(
            "- id: dir-stop-1\n  status: active\n  directive: STOP everything\n",
            encoding="utf-8",
        )
        r_status3 = subprocess.run(
            [sys.executable, "-P", stop_script, "--status"],
            cwd=str(self.tmp),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r_status3.returncode, 0, r_status3.stdout + r_status3.stderr)
        self.assertIn("dir-stop-1", r_status3.stdout)
        self.assertIn("Overall STOP status: ACTIVE", r_status3.stdout)

    def test_rsi_cycle_stop_active_detects_default_home_when_cipher_home_differs(self) -> None:
        sys.path.insert(0, str(ROOT / "scripts"))
        rsi_cycle = importlib.import_module("rsi_cycle")

        env_override = {
            "HOME": str(self.tmp),
            "MUSE_CIPHER_HOME": str(self.cipher_home),
            "MUSE_RSI_HOME": str(self.rsi_home),
        }
        with mock.patch.dict(os.environ, env_override, clear=False):
            with mock.patch.object(Path, "home", return_value=self.tmp):
                self.assertIsNone(rsi_cycle._stop_active())
                self.assertIsNone(rsi_cycle._stop_active(self.cipher_home))

                # Place STOP only in ~/.muse-rsi/STOP while MUSE_CIPHER_HOME points elsewhere
                legacy_stop = self.default_home / "STOP"
                legacy_stop.write_text("stop in default ~/.muse-rsi\n", encoding="utf-8")

                hit_noarg = rsi_cycle._stop_active()
                hit_witharg = rsi_cycle._stop_active(self.cipher_home)
                self.assertIsNotNone(hit_noarg)
                self.assertIsNotNone(hit_witharg)
                self.assertIn(str(legacy_stop), hit_noarg)
                self.assertIn(str(legacy_stop), hit_witharg)

                # Remove STOP and test active directives.yaml in ~/.muse-rsi
                legacy_stop.unlink()
                (self.default_home / "directives.yaml").write_text(
                    "- id: d-99\n  status: active\n  directive: STOP cycle\n",
                    encoding="utf-8",
                )
                hit_dir = rsi_cycle._stop_active()
                self.assertIsNotNone(hit_dir)
                self.assertIn("d-99", hit_dir)


if __name__ == "__main__":
    unittest.main(verbosity=1)
