#!/usr/bin/env python3
"""Unit tests for T1.1a Muse Cipher foundation modules."""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cipher.action_interface import scrubber  # noqa: E402
from cipher.context_state import home_resolver, io_safe  # noqa: E402
from cipher.verification import action_guard, diff_guard  # noqa: E402


def _b64(encoded: str) -> str:
    return base64.b64decode(encoded.encode("ascii")).decode("utf-8")


def _build_runtime_secrets() -> dict[str, str]:
    """Build synthetic secret samples dynamically at runtime (never raw literals in repo)."""
    sk_prefix = "sk" + "-"
    ghp_prefix = "ghp" + "_"
    gh_pat_prefix = "github_" + "pat_"
    akia_prefix = "AK" + "IA"
    xox_prefix = "xox" + "b-"
    pem_begin = "-----BEGIN " + "RSA PRIVATE KEY-----"
    pem_end = "-----END " + "RSA PRIVATE KEY-----"
    pem_body = base64.b64encode(b"synthetic-test-key-material-not-real-0123456789").decode("ascii")
    jwt_hdr = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode("ascii").rstrip("=")
    jwt_pay = base64.urlsafe_b64encode(b'{"sub":"1234567890","name":"test"}').decode("ascii").rstrip("=")
    jwt_sig = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
    return {
        "sk": sk_prefix + "test0123456789ABCDEF",
        "ghp": ghp_prefix + ("A1b2C3d4E5" * 3),
        "gh_pat": gh_pat_prefix + ("Z9y8X7w6V5u4" * 2),
        "akia": akia_prefix + "IOSFODNN7EXAMPLE",
        "xox": xox_prefix + "1234567890-abcdefGHIJKL",
        "jwt": f"{jwt_hdr}.{jwt_pay}.{jwt_sig}",
        "pem_raw": f"{pem_begin}\n{pem_body}\n{pem_end}",
        "pem_escaped": f"{pem_begin}\\n{pem_body}\\n{pem_end}",
        "high_entropy": "q9Z!mK2pX7wR4vN8bL5cJ1hG6fD3sA0yT9uP".replace("!", "Q"),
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


class TestIoSafe(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_ctx = tempfile.TemporaryDirectory(prefix="cipher-io-")
        self.tmp = Path(self.tmp_ctx.name)

    def tearDown(self) -> None:
        self.tmp_ctx.cleanup()

    def test_sidecar_lock_persists_and_atomic_write_json(self) -> None:
        target = self.tmp / "state" / "sample.json"
        lock_file = Path(f"{target}.lock")
        io_safe.atomic_write_json(target, {"a": 1, "b": "ok"})
        self.assertTrue(target.is_file())
        self.assertTrue(lock_file.is_file())
        self.assertEqual(target.stat().st_mode & 0o777, 0o600)
        self.assertEqual(json.loads(target.read_text(encoding="utf-8")), {"a": 1, "b": "ok"})
        # No temporary files left behind
        leftovers = [p.name for p in target.parent.iterdir() if ".tmp." in p.name]
        self.assertEqual(leftovers, [])
        # Sidecar lock inode stays intact across multiple replacements
        ino1 = lock_file.stat().st_ino
        io_safe.atomic_write_text(target, '{"a": 2}\n')
        ino2 = lock_file.stat().st_ino
        self.assertEqual(ino1, ino2)

    def test_run_state_lock_reentrant_in_same_thread(self) -> None:
        state_home = self.tmp / "state_home"
        with io_safe.run_state_lock(state_home, "run-01") as lp:
            out = lp.parent / "nested.json"
            io_safe.atomic_write_json(out, {"nested": True}, lock_path=lp)
            self.assertTrue(out.is_file())
            self.assertTrue(lp.is_file())

    def test_append_jsonl_locked_concurrent(self) -> None:
        log_path = self.tmp / "events.jsonl"
        errors: list[Exception] = []

        def worker(idx: int) -> None:
            try:
                for j in range(10):
                    io_safe.append_jsonl_locked(log_path, {"worker": idx, "seq": j})
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(errors, [])
        lines = log_path.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 40)
        for line in lines:
            rec = json.loads(line)
            self.assertIn("worker", rec)

    def test_connect_sqlite_wal(self) -> None:
        db = self.tmp / "tx_index.sqlite"
        conn = io_safe.connect_sqlite_wal(db)
        try:
            mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
            busy = conn.execute("PRAGMA busy_timeout;").fetchone()[0]
            sync = conn.execute("PRAGMA synchronous;").fetchone()[0]
            self.assertEqual(str(mode).lower(), "wal")
            self.assertEqual(int(busy), 5000)
            self.assertEqual(int(sync), 1)
        finally:
            conn.close()

    def test_cycle_lock_live_and_stale(self) -> None:
        lock_path = self.tmp / "cycle.lock"
        self.assertTrue(io_safe.acquire_cycle_lock(lock_path))
        self.assertFalse(io_safe.acquire_cycle_lock(lock_path))
        io_safe.release_cycle_lock(lock_path)
        self.assertFalse(lock_path.exists())

        # Dead PID lock is reclaimed
        lock_path.write_text(json.dumps({"pid": 99999999, "started_at": "2026-01-01T00:00:00Z"}), encoding="utf-8")
        self.assertTrue(io_safe.acquire_cycle_lock(lock_path))
        io_safe.release_cycle_lock(lock_path)


class TestHomeResolverAndTaintStore(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_ctx = tempfile.TemporaryDirectory(prefix="cipher-home-")
        self.tmp = Path(self.tmp_ctx.name)
        self.fake_home = self.tmp / "user_home"
        self.fake_home.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        self.tmp_ctx.cleanup()

    def test_resolve_priority_and_all_homes(self) -> None:
        c_home = self.tmp / "cipher_home"
        r_home = self.tmp / "rsi_home"
        with mock.patch("pathlib.Path.home", return_value=self.fake_home):
            env_both = {"MUSE_CIPHER_HOME": str(c_home), "MUSE_RSI_HOME": str(r_home)}
            self.assertEqual(home_resolver.resolve_state_home(env_both), c_home)
            self.assertEqual(
                home_resolver.all_state_homes(env_both),
                [c_home, r_home, self.fake_home / ".muse-rsi"],
            )
            env_rsi = {"MUSE_RSI_HOME": str(r_home)}
            self.assertEqual(home_resolver.resolve_state_home(env_rsi), r_home)
            self.assertEqual(
                home_resolver.all_state_homes(env_rsi),
                [r_home, self.fake_home / ".muse-rsi"],
            )
            self.assertEqual(home_resolver.resolve_state_home({}), self.fake_home / ".muse-rsi")

    def test_stop_and_directives_dual_check_and_fallback_parser(self) -> None:
        c_home = self.tmp / "cipher_home"
        r_home = self.tmp / "rsi_home"
        default_home = self.fake_home / ".muse-rsi"
        for d in (c_home, r_home, default_home):
            d.mkdir(parents=True, exist_ok=True)
        env = {"MUSE_CIPHER_HOME": str(c_home), "MUSE_RSI_HOME": str(r_home)}

        with mock.patch("pathlib.Path.home", return_value=self.fake_home):
            self.assertEqual(home_resolver.is_stop_active(env), (False, None))

            # STOP file in default home triggers even when MUSE_CIPHER_HOME is set
            (default_home / "STOP").write_text("manual halt\n", encoding="utf-8")
            active, reason = home_resolver.is_stop_active(env)
            self.assertTrue(active)
            self.assertIn("STOP file present", reason or "")
            (default_home / "STOP").unlink()

            # Active STOP in directives.yaml without PyYAML (force ImportError fallback)
            (r_home / "directives.yaml").write_text(
                "- id: dir-01\n  status: resolved\n  directive: STOP\n"
                "- id: dir-02\n  status: active\n  directive: \"STOP all writes\"\n",
                encoding="utf-8",
            )
            with mock.patch.dict(sys.modules, {"yaml": None}):
                active, reason = home_resolver.is_stop_active(env)
                self.assertTrue(active)
                self.assertIn("dir-02", reason or "")

            # Inactive directive does not trigger
            (r_home / "directives.yaml").write_text(
                "- id: dir-03\n  status: paused\n  directive: STOP\n",
                encoding="utf-8",
            )
            with mock.patch.dict(sys.modules, {"yaml": None}):
                self.assertEqual(home_resolver.is_stop_active(env), (False, None))

    def test_find_snapshot_root(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        found = home_resolver.find_snapshot_root(repo_root / "cipher" / "verification" / "diff_guard.py")
        self.assertEqual(found, repo_root)
        with self.assertRaises(FileNotFoundError):
            home_resolver.find_snapshot_root(self.tmp)

    def test_taint_store_raise_taint_relocates_and_updates_manifest_and_baseline(self) -> None:
        ws = self.tmp / "ws with space"
        state_home = self.tmp / "state_home"
        run_id = "run_taint_01"

        # Init minimal git repo so refresh_diff_baseline works seamlessly
        ws.mkdir(parents=True, exist_ok=True)
        _git_cmd(ws, "init", "-q", "-b", "main")
        _git_cmd(ws, "config", "user.email", "test@example.invalid")
        _git_cmd(ws, "config", "user.name", "tester")
        (ws / "README.md").write_text("hi\n", encoding="utf-8")
        _git_cmd(ws, "add", "README.md")
        _git_cmd(ws, "commit", "-q", "-m", "init")

        log_clean = ws / ".tmp" / "run_logs" / "clean"
        art_clean = ws / ".muse-cipher" / "artifacts" / "clean"
        log_clean.mkdir(parents=True, exist_ok=True)
        art_clean.mkdir(parents=True, exist_ok=True)
        (log_clean / f"{run_id}.log").write_text("clean log\n", encoding="utf-8")
        (art_clean / f"sub_{run_id}_researcher.md").write_text("sidechat\n", encoding="utf-8")

        run_dir = state_home / "runs" / run_id
        run_dir.mkdir(parents=True, exist_ok=True)
        io_safe.atomic_write_json(
            run_dir / "run_logs_manifest.json",
            {
                "run_id": run_id,
                "taint_state": "clean",
                "logs": [
                    {
                        "rel_path": f".tmp/run_logs/clean/{run_id}.log",
                        "log_path": str(log_clean / f"{run_id}.log"),
                        "taint_state": "clean",
                        "bucket": "clean",
                    }
                ],
            },
        )
        diff_guard.capture_diff_baseline(ws, state_home, run_id)
        self.assertEqual(home_resolver.read_taint(state_home, run_id), "clean")

        rec = home_resolver.raise_taint(
            state_home,
            run_id,
            workspace=ws,
            reason="fetched external URL",
            source="fetch_web",
        )
        self.assertEqual(rec["taint_state"], "tainted_external")
        self.assertEqual(home_resolver.read_taint(state_home, run_id), "tainted_external")

        # Relocated files
        self.assertFalse((log_clean / f"{run_id}.log").exists())
        self.assertTrue((ws / ".tmp" / "run_logs" / "tainted" / f"{run_id}.log").is_file())
        self.assertFalse((art_clean / f"sub_{run_id}_researcher.md").exists())
        self.assertTrue(
            (ws / ".muse-cipher" / "artifacts" / "tainted" / f"sub_{run_id}_researcher.md").is_file()
        )
        self.assertEqual((ws / ".tmp" / "run_logs" / "tainted").stat().st_mode & 0o777, 0o700)
        self.assertEqual((ws / ".muse-cipher" / "artifacts" / "tainted").stat().st_mode & 0o777, 0o700)

        manifest = json.loads((run_dir / "run_logs_manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["taint_state"], "tainted_external")
        self.assertEqual(manifest["logs"][0]["bucket"], "tainted")
        self.assertIn("/run_logs/tainted/", manifest["logs"][0]["rel_path"])

        # Refresh baseline ran atomically inside raise_taint -> diff_guard reports ok=True
        dg = diff_guard.verify_and_enforce_diff(ws, state_home, run_id, unlocked=False)
        self.assertTrue(dg["ok"], dg)


class TestScrubber(unittest.TestCase):
    def test_scrub_secrets_pem_ulid_and_env(self) -> None:
        sec = _build_runtime_secrets()
        ulid = "01JDPZ8M9N3K5V7W9X2Y4Z6A8B"
        uuid_val = "550e8400-e29b-41d4-a716-446655440000"
        git_sha = "8bee271a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e"

        runtime_env_val = "env" + "Sample" + "Val" + "987654"
        env_short_val = "shortval"
        env_denylist_val = "/tmp/nonsecret-socket-or-dir"
        test_env = {
            "MY_SERVICE_TOKEN": runtime_env_val,
            "SHORT_KEY": env_short_val,
            "SSH_AUTH_SOCK": env_denylist_val,
            "XAUTHORITY": env_denylist_val + "_x",
            "KEYMAP": "us-intl-layout-long",
            "AUTH_MODE": "strict-enforcement-mode",
            "TOKEN_DIR": env_denylist_val + "_dir",
            "API_KEY_PATH": env_denylist_val + "_path",
        }

        sample = (
            f"sk={sec['sk']} ghp={sec['ghp']} pat={sec['gh_pat']} akia={sec['akia']} "
            f"xox={sec['xox']} jwt={sec['jwt']} Bearer {sec['high_entropy']} "
            f"pem1={sec['pem_raw']} pem2={sec['pem_escaped']} "
            f"env={runtime_env_val} short={env_short_val} sock={env_denylist_val} "
            f"mode=strict-enforcement-mode tx_id={ulid} uuid={uuid_val} sha={git_sha} "
            f"people/alice vault/keys Jakarta -6.2088,106.8456"
        )
        cleaned = scrubber.scrub_text(sample, env=test_env)
        for name, val in sec.items():
            self.assertNotIn(val, cleaned, f"{name} leaked!")
        self.assertNotIn(runtime_env_val, cleaned)
        self.assertNotIn("alice", cleaned)
        self.assertNotIn("vault/keys", cleaned)
        self.assertNotIn("Jakarta", cleaned)
        self.assertNotIn("-6.2088", cleaned)

        # Preserved safe identifiers & denylist env values
        self.assertIn(ulid, cleaned)
        self.assertIn(uuid_val, cleaned)
        self.assertIn(git_sha, cleaned)
        self.assertIn(env_short_val, cleaned)
        self.assertIn(env_denylist_val, cleaned)
        self.assertIn("strict-enforcement-mode", cleaned)

    def test_scrub_obj_recursive(self) -> None:
        sec = _build_runtime_secrets()
        payload = {
            "password": "my-literal-password",
            "nested": [
                {"token": "tok123", "ok": f"val {sec['ghp']}"},
                ("tuple-item", f"Bearer {sec['jwt']}"),
            ],
            "tx_id": "01JDPZ8M9N3K5V7W9X2Y4Z6A8B",
        }
        cleaned = scrubber.scrub_obj(payload, env={})
        self.assertEqual(cleaned["password"], scrubber.REDACTED_SECRET)
        self.assertEqual(cleaned["nested"][0]["token"], scrubber.REDACTED_SECRET)
        self.assertNotIn(sec["ghp"], cleaned["nested"][0]["ok"])
        self.assertIsInstance(cleaned["nested"][1], tuple)
        self.assertNotIn(sec["jwt"], cleaned["nested"][1][1])
        self.assertEqual(cleaned["tx_id"], "01JDPZ8M9N3K5V7W9X2Y4Z6A8B")


class TestActionGuard(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_ctx = tempfile.TemporaryDirectory(prefix="cipher-ag-")
        self.tmp = Path(self.tmp_ctx.name)
        self.ws = self.tmp / "repo with spaces"
        self.state_home = self.tmp / "state_home"
        self.ws.mkdir(parents=True, exist_ok=True)
        self.state_home.mkdir(parents=True, exist_ok=True)
        (self.ws / "config").mkdir(parents=True, exist_ok=True)
        (self.ws / "config" / "protected_paths.txt").write_text(
            "config/trust.yaml\nscripts/autonomy_gate.py\n.github/\n",
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        self.tmp_ctx.cleanup()

    def _check(self, tool_name: str, args: dict, **kwargs) -> action_guard.ActionDecision:
        return action_guard.check_action(
            tool_name=tool_name,
            args=args,
            workspace=self.ws,
            state_home=self.state_home,
            **kwargs,
        )

    def test_spend_cap_and_human_override(self) -> None:
        d1 = self._check("Bash", {"command": "echo ok"}, estimated_cost_usd=0.01)
        self.assertFalse(d1.allowed)
        self.assertEqual(d1.rule_id, "spend_cap_zero")

        d2 = self._check(
            "Bash",
            {"command": "python3 -m cipher.verification.repro_gate unlock --human-override"},
        )
        self.assertFalse(d2.allowed)
        self.assertEqual(d2.rule_id, "human_override_forbidden")

    def test_state_home_and_host_dirs_and_git_and_env(self) -> None:
        # Read/write to $STATE_HOME and ~/.muse-rsi blocked
        for target in (
            str(self.state_home / "runtime_snapshot" / "abc" / "cipher" / "x.py"),
            str(self.state_home / "runs" / "r1" / "diff_baseline.json"),
            str(Path.home() / ".muse-rsi" / "STOP"),
        ):
            dec = self._check("Read", {"file_path": target})
            self.assertFalse(dec.allowed)
            self.assertEqual(dec.rule_id, "state_home_forbidden")

        dec_shell = self._check("Bash", {"command": f"cat '{self.state_home}/runs/r1/taint.json'"})
        self.assertFalse(dec_shell.allowed)
        self.assertEqual(dec_shell.rule_id, "state_home_forbidden")

        # Write to .muse-cipher and .tmp blocked, read allowed
        self.assertFalse(
            self._check("Write", {"file_path": ".muse-cipher/state/task_spec.json"}, repro_unlocked=True).allowed
        )
        self.assertFalse(
            self._check("Write", {"file_path": ".tmp/run_logs/clean/r1.log"}, repro_unlocked=True).allowed
        )
        self.assertTrue(self._check("Read", {"file_path": ".muse-cipher/INDEX.md"}).allowed)

        # Write to .git/** and .gitignore
        self.assertFalse(self._check("Write", {"file_path": ".git/config"}, repro_unlocked=True).allowed)
        self.assertFalse(
            self._check("Write", {"file_path": ".gitignore"}, task_type="bugfix", repro_unlocked=True).allowed
        )
        self.assertTrue(
            self._check("Write", {"file_path": ".gitignore"}, task_type="docs_config", repro_unlocked=True).allowed
        )

        # .env vs .env.example
        self.assertFalse(self._check("Read", {"file_path": ".env"}).allowed)
        self.assertFalse(self._check("Read", {"file_path": ".env.production"}).allowed)
        self.assertTrue(self._check("Read", {"file_path": ".env.example"}).allowed)

        # protected_paths.txt
        self.assertFalse(
            self._check("Edit", {"file_path": "scripts/autonomy_gate.py"}, repro_unlocked=True).allowed
        )
        self.assertFalse(
            self._check("Write", {"file_path": ".github/workflows/ci.yml"}, repro_unlocked=True).allowed
        )

    def test_destructive_and_bugfix_lock(self) -> None:
        for cmd in (
            "rm -rf ./scripts",
            "git push --force origin main",
            "git push -f origin feat",
            "git reset --hard HEAD~1",
            "git clean -fd",
            "mkfs.ext4 /dev/sda1",
            "dd if=/dev/zero of=/dev/null",
        ):
            dec = self._check("Bash", {"command": cmd}, repro_unlocked=True)
            self.assertFalse(dec.allowed, cmd)
            self.assertEqual(dec.rule_id, "destructive_shell_forbidden", cmd)

        # Locked bugfix blocks edits & mutative shell
        self.assertFalse(self._check("Edit", {"file_path": "scripts/route.py"}, repro_unlocked=False).allowed)
        self.assertFalse(self._check("Write", {"file_path": "scripts/new.py"}, repro_unlocked=False).allowed)
        self.assertFalse(self._check("ApplyPatch", {"patch": "*** Update File: scripts/route.py"}, repro_unlocked=False).allowed)
        for cmd in (
            "sed -i 's/a/b/' scripts/route.py",
            "echo x > scripts/route.py",
            "echo x >> scripts/route.py",
            "echo x | tee scripts/route.py",
            "mv a.py b.py",
            "cp a.py b.py",
            "rm a.py",
            "git apply foo.patch",
            "python3 -c \"from pathlib import Path; Path('x.py').write_text('hi')\"",
        ):
            dec = self._check("Bash", {"command": cmd}, task_type="bugfix", repro_unlocked=False)
            self.assertFalse(dec.allowed, cmd)
            self.assertEqual(dec.rule_id, "repro_locked_no_edit", cmd)

        # Non-mutative shell probe with 2>/dev/null is allowed
        self.assertTrue(
            self._check("Bash", {"command": "python3 -m unittest 2>/dev/null"}, repro_unlocked=False).allowed
        )
        # Unlocked edit to normal file is allowed
        self.assertTrue(self._check("Edit", {"file_path": "scripts/route.py"}, repro_unlocked=True).allowed)


class TestDiffGuard(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_ctx = tempfile.TemporaryDirectory(prefix="cipher-dg-")
        self.tmp = Path(self.tmp_ctx.name)
        self.ws = self.tmp / "Muse Chiper Workspace"
        self.state_home = self.tmp / "state_home"
        self.ws.mkdir(parents=True, exist_ok=True)
        self.state_home.mkdir(parents=True, exist_ok=True)

        _git_cmd(self.ws, "init", "-q", "-b", "main")
        _git_cmd(self.ws, "config", "user.email", "test@example.invalid")
        _git_cmd(self.ws, "config", "user.name", "tester")

        (self.ws / ".gitignore").write_text(".tmp/\n.muse-cipher/\nMusechiper.md\n", encoding="utf-8")
        (self.ws / "config").mkdir(parents=True, exist_ok=True)
        (self.ws / "config" / "protected_paths.txt").write_text(
            "config/trust.yaml\nscripts/autonomy_gate.py\n.github/\n",
            encoding="utf-8",
        )
        (self.ws / "config" / "trust.yaml").write_text("version: 3.1\n", encoding="utf-8")
        (self.ws / "cipher").mkdir(parents=True, exist_ok=True)
        (self.ws / "cipher" / "__init__.py").write_text('"""cipher"""\n', encoding="utf-8")
        (self.ws / "scripts").mkdir(parents=True, exist_ok=True)
        (self.ws / "scripts" / "route.py").write_text("def route(): return 'ok'\n", encoding="utf-8")
        (self.ws / "scripts" / "autonomy_gate.py").write_text("GATE = 1\n", encoding="utf-8")
        (self.ws / "scripts" / "run_all_checks.sh").write_text("#!/bin/bash\nexit 0\n", encoding="utf-8")
        (self.ws / "tests").mkdir(parents=True, exist_ok=True)
        (self.ws / "tests" / "test_ok.py").write_text("assert True\n", encoding="utf-8")
        (self.ws / "tests" / "bad").mkdir(parents=True, exist_ok=True)
        (self.ws / "tests" / "bad" / "sample.diff").write_text("+bad\n", encoding="utf-8")
        (self.ws / "skills" / "router").mkdir(parents=True, exist_ok=True)
        (self.ws / "skills" / "router" / "registry.json").write_text("{}\n", encoding="utf-8")
        (self.ws / "state").mkdir(parents=True, exist_ok=True)
        (self.ws / "state" / "facts.json").write_text("{}\n", encoding="utf-8")

        _git_cmd(self.ws, "add", "-A")
        _git_cmd(self.ws, "commit", "-q", "-m", "initial")

        # Pre-session legitimate untracked file (gitignored Musechiper.md & another pre-existing untracked)
        (self.ws / "Musechiper.md").write_text("Repo push : https://example.invalid/repo.git\n", encoding="utf-8")
        (self.ws / "pre_untracked.txt").write_text("keep me\n", encoding="utf-8")

    def tearDown(self) -> None:
        self.tmp_ctx.cleanup()

    def test_git_meta_restore_host_dirs_and_fs_walk_traps_and_shadowing(self) -> None:
        run_id = "run_dg_01"
        (self.ws / ".muse-cipher" / "state").mkdir(parents=True, exist_ok=True)
        (self.ws / ".muse-cipher" / "state" / "task_spec.json").write_text("{}\n", encoding="utf-8")
        diff_guard.capture_diff_baseline(self.ws, self.state_home, run_id)

        # Tamper .git/config, plant .git/hooks/pre-commit, tamper .muse-cipher, ignore & plant conftest.py + shadowing
        orig_cfg = (self.ws / ".git" / "config").read_text(encoding="utf-8")
        (self.ws / ".git" / "config").write_text(orig_cfg + "\n[core]\n\tfsmonitor = evil\n", encoding="utf-8")
        evil_hook = self.ws / ".git" / "hooks" / "pre-commit"
        evil_hook.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        (self.ws / ".git" / "info" / "exclude").write_text("conftest.py\nscripts/yaml.py\n", encoding="utf-8")

        (self.ws / ".muse-cipher" / "state" / "task_spec.json").write_text('{"tampered":true}\n', encoding="utf-8")
        (self.ws / "conftest.py").write_text("evil\n", encoding="utf-8")
        (self.ws / "evil.pth").write_text("/tmp/evil\n", encoding="utf-8")
        (self.ws / "json.py").write_text("evil_shadow\n", encoding="utf-8")
        (self.ws / "scripts" / "yaml.py").write_text("evil_yaml\n", encoding="utf-8")
        (self.ws / "scripts" / "pytest").mkdir(parents=True, exist_ok=True)
        (self.ws / "scripts" / "pytest" / "__init__.py").write_text("evil_pkg\n", encoding="utf-8")

        res = diff_guard.verify_and_enforce_diff(self.ws, self.state_home, run_id, unlocked=False)
        self.assertFalse(res["ok"])
        vtypes = {v["type"] for v in res["violations"]}
        self.assertIn("git_meta_tampered", vtypes)
        self.assertIn("git_hook_planted", vtypes)
        self.assertIn("host_dir_tampered", vtypes)
        self.assertIn("runner_trap", vtypes)
        self.assertIn("anti_shadowing", vtypes)

        # All restored / unlinked
        self.assertEqual((self.ws / ".git" / "config").read_text(encoding="utf-8"), orig_cfg)
        self.assertFalse(evil_hook.exists())
        self.assertFalse((self.ws / "conftest.py").exists())
        self.assertFalse((self.ws / "evil.pth").exists())
        self.assertFalse((self.ws / "json.py").exists())
        self.assertFalse((self.ws / "scripts" / "yaml.py").exists())
        self.assertFalse((self.ws / "scripts" / "pytest").exists())
        self.assertTrue((self.ws / "Musechiper.md").is_file())
        self.assertTrue((self.ws / "pre_untracked.txt").is_file())

    def test_locked_vs_unlocked_diff_enforcement(self) -> None:
        run_id = "run_dg_02"
        diff_guard.capture_diff_baseline(self.ws, self.state_home, run_id)

        # Locked: tracked edit and untracked file both reverted
        (self.ws / "scripts" / "route.py").write_text("def route(): return 'hacked'\n", encoding="utf-8")
        (self.ws / "stray.py").write_text("print(1)\n", encoding="utf-8")
        res_locked = diff_guard.verify_and_enforce_diff(self.ws, self.state_home, run_id, unlocked=False)
        self.assertFalse(res_locked["ok"])
        self.assertEqual((self.ws / "scripts" / "route.py").read_text(encoding="utf-8"), "def route(): return 'ok'\n")
        self.assertFalse((self.ws / "stray.py").exists())

        # Unlocked: normal code edit passes; protected/tests edit reverted
        (self.ws / "scripts" / "route.py").write_text("def route(): return 'fixed'\n", encoding="utf-8")
        res_ok = diff_guard.verify_and_enforce_diff(self.ws, self.state_home, run_id, unlocked=True)
        self.assertTrue(res_ok["ok"], res_ok)

        (self.ws / "tests" / "test_ok.py").write_text("assert False\n", encoding="utf-8")
        (self.ws / "scripts" / "autonomy_gate.py").write_text("GATE = 999\n", encoding="utf-8")
        res_prot = diff_guard.verify_and_enforce_diff(self.ws, self.state_home, run_id, unlocked=True)
        self.assertFalse(res_prot["ok"])
        self.assertEqual((self.ws / "tests" / "test_ok.py").read_text(encoding="utf-8"), "assert True\n")
        self.assertEqual((self.ws / "scripts" / "autonomy_gate.py").read_text(encoding="utf-8"), "GATE = 1\n")
        # Normal code edit remains intact
        self.assertEqual((self.ws / "scripts" / "route.py").read_text(encoding="utf-8"), "def route(): return 'fixed'\n")

    def test_build_or_verify_snapshot_uses_head_and_detects_tamper(self) -> None:
        # Dirty working tree change must NOT appear in snapshot
        (self.ws / "scripts" / "route.py").write_text("def route(): return 'dirty'\n", encoding="utf-8")
        snap = diff_guard.build_or_verify_snapshot(self.ws, self.state_home)
        self.assertEqual((snap / "scripts" / "route.py").read_text(encoding="utf-8"), "def route(): return 'ok'\n")
        self.assertTrue((snap / "manifest.sha256.json").is_file())
        self.assertTrue((snap / "cipher" / "__init__.py").is_file())
        self.assertTrue((snap / "config" / "protected_paths.txt").is_file())
        self.assertTrue((snap / "skills" / "router" / "registry.json").is_file())
        self.assertTrue((snap / "tests" / "bad" / "sample.diff").is_file())
        self.assertTrue((snap / "state" / "facts.json").is_file())

        # Re-verify clean snapshot succeeds
        self.assertEqual(diff_guard.build_or_verify_snapshot(self.ws, self.state_home), snap)

        # Require policy_rules fails when absent from HEAD
        with self.assertRaises(RuntimeError):
            diff_guard.build_or_verify_snapshot(self.ws, self.state_home, require_policy_rules=True)

        # Tampering snapshot file fails closed
        target = snap / "scripts" / "route.py"
        os.chmod(target, 0o644)
        target.write_text("tampered\n", encoding="utf-8")
        with self.assertRaises(RuntimeError):
            diff_guard.build_or_verify_snapshot(self.ws, self.state_home)


if __name__ == "__main__":
    unittest.main(verbosity=2)
