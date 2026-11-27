#!/usr/bin/env python3
"""Unit and integration tests for T1.3: repro_gate and features_store."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cipher.action_interface import scrubber  # noqa: E402
from cipher.verification import features_store, repro_gate  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent


def _build_runtime_fake_secret() -> str:
    """Assemble a synthetic secret only at runtime (never raw secret literals in repo)."""
    return ("sk" + "-") + ("TestRunSecret0123456789ABCD")


def _primary_run_budget_probe() -> list[str]:
    return [
        "python3",
        "-P",
        "-c",
        (
            "import pathlib, shutil, subprocess, sys, tempfile\n"
            "p_tgt = pathlib.Path('scripts/run_budget.py')\n"
            "if not p_tgt.is_file():\n"
            "    sys.stderr.write(\"can't open file 'scripts/run_budget.py'\\n\")\n"
            "    sys.exit(2)\n"
            "d = tempfile.mkdtemp()\n"
            "try:\n"
            "    p = pathlib.Path(d) / 'b.json'\n"
            "    r = subprocess.run([sys.executable, str(p_tgt), 'start', '--task', 'repro-zero', "
            "'--budget', '0', '--file', str(p), '--force'], capture_output=True)\n"
            "    sys.stderr.buffer.write(r.stderr)\n"
            "    err = r.stderr.decode('utf-8', 'replace').lower()\n"
            "    sys.exit(0 if (r.returncode == 2 and 'unrecognized arguments' not in err "
            "and any(k in err for k in ('budget', 'positive'))) else 1)\n"
            "finally:\n"
            "    shutil.rmtree(d, ignore_errors=True)"
        ),
    ]


def _edge_run_budget_probe() -> list[str]:
    return [
        "python3",
        "-P",
        "-c",
        (
            "import pathlib, shutil, subprocess, sys, tempfile\n"
            "p_tgt = pathlib.Path('scripts/run_budget.py')\n"
            "if not p_tgt.is_file():\n"
            "    sys.stderr.write(\"can't open file 'scripts/run_budget.py'\\n\")\n"
            "    sys.exit(2)\n"
            "d = tempfile.mkdtemp()\n"
            "try:\n"
            "    p = pathlib.Path(d) / 'b.json'\n"
            "    r = subprocess.run([sys.executable, str(p_tgt), 'start', '--task', 'repro-neg', "
            "'--budget', '-1', '--file', str(p), '--force'], capture_output=True)\n"
            "    sys.stderr.buffer.write(r.stderr)\n"
            "    err = r.stderr.decode('utf-8', 'replace').lower()\n"
            "    sys.exit(0 if (r.returncode == 2 and 'unrecognized arguments' not in err "
            "and any(k in err for k in ('budget', 'positive'))) else 1)\n"
            "finally:\n"
            "    shutil.rmtree(d, ignore_errors=True)"
        ),
    ]


class TestBuildBwrapArgv(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_ctx = tempfile.TemporaryDirectory(prefix="cipher-bwrap-")
        self.tmp = Path(self.tmp_ctx.name)
        self.ws = self.tmp / "ws"
        self.repo = self.tmp / "repo"
        self.ws.mkdir()
        self.repo.mkdir()
        self.soul = repro_gate.prepare_soul_fixture(self.tmp / "host_soul")

    def tearDown(self) -> None:
        self.tmp_ctx.cleanup()

    def test_ro_verify_flags_and_mounts(self) -> None:
        argv = repro_gate.build_bwrap_argv(
            mode="ro_verify",
            workspace=self.ws,
            cmd=["python3", "-P", "-c", "print('ok')"],
            taint_state="clean",
            protected_paths_file=REPO_ROOT / "config" / "protected_paths.txt",
            repo=self.repo,
            soul_fixture=self.soul,
        )
        self.assertEqual(argv[0], "bwrap")
        self.assertIn("--unshare-net", argv)
        self.assertIn("--die-with-parent", argv)
        self.assertIn("--new-session", argv)
        self.assertIn("--proc", argv)
        self.assertIn("/proc", argv)
        self.assertIn("--dev", argv)
        self.assertIn("/dev", argv)
        self.assertIn("--chdir", argv)
        self.assertIn("/work", argv)
        self.assertNotIn("--bind", argv)

        # Verify workspace ro-bind
        ro_pairs = [
            (argv[i + 1], argv[i + 2])
            for i in range(len(argv) - 2)
            if argv[i] == "--ro-bind"
        ]
        self.assertIn((str(self.ws), "/work"), ro_pairs)
        self.assertIn((str(self.soul), "/tmp/sandbox_home/SOUL.md"), ro_pairs)
        self.assertIn((str(self.repo), "/repo"), ro_pairs)

        # Never bind root, /home, or host state dirs
        dests = {d for _, d in ro_pairs}
        self.assertNotIn("/", dests)
        self.assertNotIn("/home", dests)

        # Verify tainted dirs and /repo/{.tmp,.muse-cipher} masked by --tmpfs when clean
        tmpfs_targets = [
            argv[i + 1]
            for i in range(len(argv) - 1)
            if argv[i] == "--tmpfs"
        ]
        self.assertIn("/work/.tmp/run_logs/tainted", tmpfs_targets)
        self.assertIn("/work/.muse-cipher/artifacts/tainted", tmpfs_targets)
        self.assertIn("/repo/.tmp", tmpfs_targets)
        self.assertIn("/repo/.muse-cipher", tmpfs_targets)
        self.assertIn("/tmp", tmpfs_targets)

        # Verify env isolation
        self.assertIn("MUSE_CIPHER_HOME", argv)
        self.assertIn("MUSE_RSI_HOME", argv)
        self.assertIn("MUSE_RSI_SOUL", argv)
        self.assertEqual(argv[-4:], ["python3", "-P", "-c", "print('ok')"])

    def test_tainted_session_omits_tainted_tmpfs(self) -> None:
        argv = repro_gate.build_bwrap_argv(
            mode="ro_verify",
            workspace=self.ws,
            cmd=["python3", "-V"],
            taint_state="tainted_external",
            soul_fixture=self.soul,
        )
        tmpfs_targets = [
            argv[i + 1]
            for i in range(len(argv) - 1)
            if argv[i] == "--tmpfs"
        ]
        self.assertNotIn("/work/.tmp/run_logs/tainted", tmpfs_targets)
        self.assertNotIn("/work/.muse-cipher/artifacts/tainted", tmpfs_targets)

    def test_rw_unlocked_binds_work_and_ro_protects_real_protected_paths(self) -> None:
        # Mirror some real protected_paths entries in ws
        for rel_dir in (".git", "tests", "config", "cipher", "scripts", "setup/templates"):
            (self.ws / rel_dir).mkdir(parents=True, exist_ok=True)
        for rel_file in (
            "config/protected_paths.txt",
            "scripts/autonomy_gate.py",
            "scripts/run_all_checks.sh",
            "setup/templates/SOUL-system.md",
            "SOUL.md",
        ):
            (self.ws / rel_file).write_text("placeholder\n", encoding="utf-8")

        real_protected = REPO_ROOT / "config" / "protected_paths.txt"
        argv = repro_gate.build_bwrap_argv(
            mode="rw_unlocked",
            workspace=self.ws,
            cmd=["python3", "-V"],
            protected_paths_file=real_protected,
            soul_fixture=self.soul,
        )
        bind_pairs = [
            (argv[i + 1], argv[i + 2])
            for i in range(len(argv) - 2)
            if argv[i] == "--bind"
        ]
        self.assertIn((str(self.ws), "/work"), bind_pairs)

        ro_dests = {
            argv[i + 2]
            for i in range(len(argv) - 2)
            if argv[i] == "--ro-bind"
        }
        for expected in (
            "/work/.git",
            "/work/.tmp",
            "/work/.muse-cipher",
            "/work/tests",
            "/work/config",
            "/work/cipher",
            "/work/scripts/autonomy_gate.py",
            "/work/scripts/run_all_checks.sh",
            "/work/setup/templates/SOUL-system.md",
            "/work/SOUL.md",
        ):
            self.assertIn(expected, ro_dests)

        # Ensure 0 comment lines from protected_paths.txt leaked into argv
        for tok in argv:
            self.assertFalse(tok.lstrip().startswith("#"), f"Comment leaked into bwrap argv: {tok!r}")


class TestInvalidProbeAndReproGate(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_ctx = tempfile.TemporaryDirectory(prefix="cipher-repro-")
        self.tmp = Path(self.tmp_ctx.name)
        self.state_home = self.tmp / "state_home"
        self.ws = self.tmp / "ws"
        self.ws.mkdir(parents=True)

    def tearDown(self) -> None:
        self.tmp_ctx.cleanup()

    def test_is_invalid_probe_matrix(self) -> None:
        for rc in (5, 126, 127):
            invalid, reason = repro_gate.is_invalid_probe(rc, "")
            self.assertTrue(invalid, f"rc={rc} must be INVALID_PROBE")
            self.assertIn(str(rc), reason)

        stderr_cases = [
            "ImportError: cannot import name foo",
            "ModuleNotFoundError: No module named 'missing_mod'",
            "SyntaxError: invalid syntax",
            "python3: can't open file 'missing.py': [Errno 2] No such file or directory",
            "error: unrecognized arguments: --bogus-flag",
            "bwrap: execvp foo: No such file or directory",
            "execvp failed: permission denied",
            "No such file or directory",
        ]
        for msg in stderr_cases:
            invalid, _ = repro_gate.is_invalid_probe(1, msg)
            self.assertTrue(invalid, f"stderr {msg!r} must be INVALID_PROBE")

        invalid_ok, _ = repro_gate.is_invalid_probe(1, "AssertionError: expected exit 2, got 0")
        self.assertFalse(invalid_ok)
        invalid_empty, _ = repro_gate.is_invalid_probe(1, "")
        self.assertFalse(invalid_empty)

    def test_real_repo_run_budget_probes_confirm_bugfix_repro(self) -> None:
        primary_cmd = _primary_run_budget_probe()
        edge_cmd = _edge_run_budget_probe()
        self.assertEqual(
            repro_gate.canonical_cmd_sha256(primary_cmd),
            "c0427aee8a5c45576ef18ebb7de3d707bc7a51b8e037e102bb34cf8ebd356348",
        )
        self.assertEqual(
            repro_gate.canonical_cmd_sha256(edge_cmd),
            "d37a17aa09dd610853838ba2903fe07a6adb35cb6e476cbb6961bb9bb1efed6e",
        )

        # Track whether .tmp / .muse-cipher pre-existed in REPO_ROOT so we leave REPO_ROOT clean
        had_tmp = (REPO_ROOT / ".tmp").exists()
        had_mc = (REPO_ROOT / ".muse-cipher").exists()
        try:
            run_id = "repro-real-01"
            repro_gate.write_repro_policy(
                self.state_home,
                run_id,
                task_type="bugfix",
                repro_cmd_allowlist={
                    "primary": primary_cmd,
                    "edge_1": edge_cmd,
                },
                edge_probes=["edge_1"],
            )
            ev = repro_gate.run_repro_gate(self.state_home, run_id, REPO_ROOT)
            self.assertTrue(ev["unlocked"])
            self.assertEqual(ev["status"], "REPRO_CONFIRMED")
            self.assertEqual(ev["exit_code"], 1)

            # Directly verify edge_1 also returns valid exit 1 on real scripts/run_budget.py
            edge_res = repro_gate.run_in_sandbox(
                edge_cmd,
                workspace=REPO_ROOT,
                state_home=self.state_home,
                run_id=run_id,
                mode="ro_verify",
            )
            self.assertEqual(edge_res["returncode"], 1)
            self.assertFalse(edge_res["invalid_probe"])
            self.assertFalse((self.state_home / "sandboxes" / f"sandbox_{run_id}").exists())
        finally:
            if not had_tmp and (REPO_ROOT / ".tmp").exists():
                shutil.rmtree(REPO_ROOT / ".tmp", ignore_errors=True)
            if not had_mc and (REPO_ROOT / ".muse-cipher").exists():
                shutil.rmtree(REPO_ROOT / ".muse-cipher", ignore_errors=True)

    def test_e02_abstain_when_primary_and_edge_already_passing(self) -> None:
        run_id = "e02-abstain"
        repro_gate.write_repro_policy(
            self.state_home,
            run_id,
            task_type="bugfix",
            repro_cmd_allowlist={
                "primary": ["python3", "-P", "-c", "import sys; sys.exit(0)"],
                "edge_1": ["python3", "-P", "-c", "import sys; sys.exit(0)"],
            },
            edge_probes=["edge_1"],
        )
        ev = repro_gate.run_repro_gate(self.state_home, run_id, self.ws)
        self.assertFalse(ev["unlocked"])
        self.assertEqual(ev["status"], "ABSTAIN_ALREADY_PASSING")
        self.assertEqual(ev["edge_probes_run"], 1)

    def test_e03_edge_repro_confirmed_when_smoke_passes(self) -> None:
        run_id = "e03-edge"
        repro_gate.write_repro_policy(
            self.state_home,
            run_id,
            task_type="bugfix",
            repro_cmd_allowlist={
                "primary": ["python3", "-P", "-c", "import sys; sys.exit(0)"],
                "edge_1": ["python3", "-P", "-c", "import sys; sys.stderr.write('edge fail\\n'); sys.exit(1)"],
            },
            edge_probes=["edge_1"],
        )
        ev = repro_gate.run_repro_gate(self.state_home, run_id, self.ws)
        self.assertTrue(ev["unlocked"])
        self.assertEqual(ev["status"], "EDGE_REPRO_CONFIRMED")
        self.assertEqual(ev["edge_probes_run"], 1)
        self.assertEqual(ev["exit_code"], 1)

    def test_broken_probes_mark_invalid_and_keep_locked(self) -> None:
        broken_cmds = [
            ("exit5", ["python3", "-P", "-c", "import sys; sys.exit(5)"]),
            ("syntax", ["python3", "-P", "-c", "def broken(:"]),
            ("cantopen", ["python3", "-P", "nonexistent_probe_file.py"]),
            ("importerr", ["python3", "-P", "-c", "import nonexistent_cipher_mod_xyz"]),
        ]
        for label, cmd in broken_cmds:
            run_id = f"inv-{label}"
            repro_gate.write_repro_policy(
                self.state_home,
                run_id,
                task_type="bugfix",
                repro_cmd_allowlist={"primary": cmd},
            )
            ev = repro_gate.run_repro_gate(self.state_home, run_id, self.ws)
            self.assertFalse(ev["unlocked"], f"{label} must never unlock Edit")
            self.assertEqual(ev["status"], "INVALID_PROBE", f"{label} must be INVALID_PROBE")

    def test_policy_tamper_rejected_fail_closed(self) -> None:
        run_id = "tamper-pol"
        repro_gate.write_repro_policy(
            self.state_home,
            run_id,
            task_type="bugfix",
            repro_cmd_allowlist={"primary": ["python3", "-P", "-c", "import sys; sys.exit(1)"]},
        )
        pol_path = self.state_home / "runs" / run_id / "repro_policy.json"
        pol = json.loads(pol_path.read_text(encoding="utf-8"))
        pol["repro_cmd_allowlist"]["primary"] = ["python3", "-P", "-c", "import sys; sys.exit(2)"]
        pol_path.write_text(json.dumps(pol), encoding="utf-8")

        with self.assertRaises(ValueError):
            repro_gate.run_repro_gate(self.state_home, run_id, self.ws)

    def test_non_bugfix_unlocks_and_scrubber_runs_on_evidence(self) -> None:
        run_id = "feat-01"
        repro_gate.write_repro_policy(
            self.state_home,
            run_id,
            task_type="feature",
            repro_cmd_allowlist={},
        )
        ev = repro_gate.run_repro_gate(self.state_home, run_id, self.ws)
        self.assertTrue(ev["unlocked"])
        self.assertEqual(ev["reason"], "non_bugfix_task")

        # Secret emitted in stderr must be scrubbed from repro_evidence.json
        secret = _build_runtime_fake_secret()
        run_sec = "scrub-ev"
        repro_gate.write_repro_policy(
            self.state_home,
            run_sec,
            task_type="bugfix",
            repro_cmd_allowlist={
                "primary": [
                    "python3",
                    "-P",
                    "-c",
                    f"import sys; sys.stderr.write({secret!r} + '\\n'); sys.exit(1)",
                ]
            },
        )
        ev2 = repro_gate.run_repro_gate(self.state_home, run_sec, self.ws)
        ev_file = self.state_home / "runs" / run_sec / "repro_evidence.json"
        raw_disk = ev_file.read_text(encoding="utf-8")
        self.assertNotIn(secret, raw_disk)
        self.assertIn(scrubber.REDACTED_SECRET, raw_disk)
        self.assertEqual(ev_file.stat().st_mode & 0o777, 0o600)
        self.assertTrue(ev2["unlocked"])

    def test_human_override_unlock(self) -> None:
        run_id = "override-01"
        ev = repro_gate.human_override_unlock(self.state_home, run_id, "confirmed manual repro")
        self.assertTrue(ev["unlocked"])
        self.assertEqual(ev["status"], "HUMAN_OVERRIDE")
        ev_file = self.state_home / "runs" / run_id / "repro_evidence.json"
        self.assertTrue(ev_file.is_file())
        self.assertEqual(ev_file.stat().st_mode & 0o777, 0o600)

    def test_sandbox_isolation_and_fallback_cleanup(self) -> None:
        run_id = "sbx-check"
        app = self.ws / "app.py"
        app.write_text("VALUE = 'ok'\n", encoding="utf-8")

        # Test primary sandbox backend (bwrap if usable, else fallback)
        res = repro_gate.run_in_sandbox(
            [
                "python3",
                "-P",
                "-c",
                (
                    "import os, pathlib\n"
                    "assert os.environ.get('MUSE_CIPHER_HOME') is None\n"
                    "assert os.environ.get('MUSE_RSI_HOME') is None\n"
                    "soul = pathlib.Path(os.environ['MUSE_RSI_SOUL']).read_text()\n"
                    "assert 'Autonomy' in soul\n"
                    "print(pathlib.Path('app.py').read_text().strip())\n"
                ),
            ],
            workspace=self.ws,
            state_home=self.state_home,
            run_id=run_id,
            mode="ro_verify",
        )
        self.assertEqual(res["returncode"], 0, msg=res["stderr"])
        self.assertIn("VALUE = 'ok'", res["stdout"])
        self.assertFalse((self.state_home / "sandboxes" / f"sandbox_{run_id}").exists())

        if res["backend"] == "bwrap":
            # In ro_verify bwrap, writing to /work must fail with EROFS
            ro_write = repro_gate.run_in_sandbox(
                ["python3", "-P", "-c", "open('evil.txt', 'w').write('x')"],
                workspace=self.ws,
                state_home=self.state_home,
                run_id=run_id,
                mode="ro_verify",
            )
            self.assertNotEqual(ro_write["returncode"], 0)
            self.assertFalse((self.ws / "evil.txt").exists())

        # Explicitly verify clean-copy fallback + cleanup + integrity check
        fb_run = "sbx-fallback"
        with mock.patch.object(repro_gate, "is_bwrap_usable", return_value=False):
            fb_res = repro_gate.run_in_sandbox(
                [
                    "python3",
                    "-P",
                    "-c",
                    (
                        "import os, pathlib\n"
                        "assert os.environ.get('MUSE_CIPHER_HOME') is None\n"
                        "assert os.environ.get('MUSE_RSI_HOME') is None\n"
                        "assert pathlib.Path(os.environ['MUSE_RSI_SOUL']).is_file()\n"
                        "assert pathlib.Path('app.py').is_file()\n"
                    ),
                ],
                workspace=self.ws,
                state_home=self.state_home,
                run_id=fb_run,
                mode="ro_verify",
            )
        self.assertEqual(fb_res["backend"], "clean_copy_fallback")
        self.assertEqual(fb_res["returncode"], 0, msg=fb_res["stderr"])
        self.assertFalse((self.state_home / "sandboxes" / f"sandbox_{fb_run}").exists())


class TestFeaturesStore(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_ctx = tempfile.TemporaryDirectory(prefix="cipher-features-")
        self.tmp = Path(self.tmp_ctx.name)
        self.state_home = self.tmp / "state_home"
        self.ws = self.tmp / "ws"
        self.ws.mkdir(parents=True)

    def tearDown(self) -> None:
        self.tmp_ctx.cleanup()

    def test_init_forces_default_fail_and_locks_sha256(self) -> None:
        run_id = "feat-init"
        cmd1 = ["python3", "-P", "-c", "import sys; sys.exit(0)"]
        store = features_store.init_features(
            self.state_home,
            run_id,
            [
                {
                    "id": "F-01",
                    "description": "Always forced false initially",
                    "verify_cmd": cmd1,
                    "passes": True,  # caller attempt to spoof passes=True
                    "verified_at": "2026-01-01T00:00:00Z",
                    "last_exit_code": 0,
                }
            ],
        )
        feat = store["features"][0]
        self.assertFalse(feat["passes"])
        self.assertIsNone(feat["verified_at"])
        self.assertIsNone(feat["last_exit_code"])
        self.assertFalse(feat["verified_by_host"])
        self.assertEqual(feat["verify_cmd_sha256"], repro_gate.canonical_cmd_sha256(cmd1))
        self.assertFalse(features_store.all_features_pass(self.state_home, run_id))

        fpath = self.state_home / "runs" / run_id / "features.json"
        self.assertEqual(fpath.stat().st_mode & 0o777, 0o600)

    def test_verify_feature_pass_fail_invalid_and_tamper(self) -> None:
        run_id = "feat-verify"
        target_py = self.ws / "check_me.py"
        target_py.write_text("import sys\nOK = False\nsys.exit(0 if OK else 1)\n", encoding="utf-8")

        features_store.init_features(
            self.state_home,
            run_id,
            [
                {
                    "id": "F-01",
                    "description": "Checks OK is True",
                    "verify_cmd": ["python3", "-P", "check_me.py"],
                },
                {
                    "id": "F-02",
                    "description": "Invalid probe exit 5 must not pass",
                    "verify_cmd": ["python3", "-P", "-c", "import sys; sys.exit(5)"],
                },
            ],
        )

        # Initially F-01 fails
        res1 = features_store.verify_feature(self.state_home, run_id, "F-01", workspace=self.ws)
        self.assertFalse(res1["passes"])
        self.assertFalse(res1["invalid_probe"])
        self.assertEqual(res1["last_exit_code"], 1)
        self.assertFalse(features_store.all_features_pass(self.state_home, run_id))

        # Fix target_py -> F-01 flips to passes=True
        target_py.write_text("import sys\nOK = True\nsys.exit(0 if OK else 1)\n", encoding="utf-8")
        res1_pass = features_store.verify_feature(self.state_home, run_id, "F-01", workspace=self.ws)
        self.assertTrue(res1_pass["passes"])
        self.assertTrue(res1_pass["verified_by_host"])
        self.assertIsNotNone(res1_pass["verified_at"])
        self.assertEqual(res1_pass["last_exit_code"], 0)
        # F-02 still fails -> all_features_pass still False
        self.assertFalse(features_store.all_features_pass(self.state_home, run_id))

        # F-02 returns exit 5 -> invalid_probe=True, passes=False
        res2 = features_store.verify_feature(self.state_home, run_id, "F-02", workspace=self.ws)
        self.assertFalse(res2["passes"])
        self.assertTrue(res2["invalid_probe"])

        # Tamper F-02 verify_cmd without updating sha256 -> fail-closed ValueError
        fpath = self.state_home / "runs" / run_id / "features.json"
        data = json.loads(fpath.read_text(encoding="utf-8"))
        data["features"][1]["verify_cmd"] = ["python3", "-P", "-c", "import sys; sys.exit(0)"]
        fpath.write_text(json.dumps(data), encoding="utf-8")

        with self.assertRaises(ValueError):
            features_store.verify_feature(self.state_home, run_id, "F-02", workspace=self.ws)

        # Sandbox dir must be clean
        self.assertFalse((self.state_home / "sandboxes" / f"sandbox_{run_id}").exists())

    def test_all_features_pass_true_when_all_verified(self) -> None:
        run_id = "feat-all-ok"
        features_store.init_features(
            self.state_home,
            run_id,
            [
                {"id": "F-01", "verify_cmd": ["python3", "-P", "-c", "import sys; sys.exit(0)"]},
                {"id": "F-02", "verify_cmd": ["python3", "-P", "-c", "import sys; sys.exit(0)"]},
            ],
        )
        features_store.verify_feature(self.state_home, run_id, "F-01", workspace=self.ws)
        self.assertFalse(features_store.all_features_pass(self.state_home, run_id))
        features_store.verify_feature(self.state_home, run_id, "F-02", workspace=self.ws)
        self.assertTrue(features_store.all_features_pass(self.state_home, run_id))


if __name__ == "__main__":
    unittest.main(verbosity=2)
