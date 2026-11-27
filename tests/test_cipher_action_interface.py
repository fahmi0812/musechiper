#!/usr/bin/env python3
"""Unit tests for T1.2 Muse Cipher action_interface modules."""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cipher.action_interface import search_tools, stdout_guard  # noqa: E402
from cipher.action_interface.tools import (  # noqa: E402
    TOOL_CATALOG,
    fetch_url,
    read_artifact,
    read_file_lines,
    read_run_log,
    rg_search,
)
from cipher.context_state import home_resolver  # noqa: E402
from cipher.verification import diff_guard  # noqa: E402


def _build_runtime_secrets() -> dict[str, str]:
    """Assemble synthetic secrets dynamically at runtime (no raw literals in repo)."""
    sk_prefix = "sk" + "-"
    ghp_prefix = "ghp" + "_"
    akia_prefix = "AK" + "IA"
    pem_begin = "-----BEGIN " + "RSA PRIVATE KEY-----"
    pem_end = "-----END " + "RSA PRIVATE KEY-----"
    pem_body = base64.b64encode(b"synthetic-action-interface-test-key-0123456789").decode("ascii")
    jwt_hdr = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode("ascii").rstrip("=")
    jwt_pay = base64.urlsafe_b64encode(b'{"sub":"9876543210","role":"test"}').decode("ascii").rstrip("=")
    jwt_sig = "ZyXwVuTsRqPoNmLkJiHgFeDcBa9876543210"
    env_tok = "dyn" + "Runtime" + "EnvSecret" + "Value99"
    return {
        "sk": sk_prefix + "test9876543210FEDCBA",
        "ghp": ghp_prefix + ("X9y8Z7w6V5" * 3),
        "akia": akia_prefix + "IOSFODNN7EXAMPLE",
        "jwt": f"{jwt_hdr}.{jwt_pay}.{jwt_sig}",
        "pem_raw": f"{pem_begin}\n{pem_body}\n{pem_end}",
        "env_tok": env_tok,
    }


def _init_git_ws(ws: Path) -> None:
    ws.mkdir(parents=True, exist_ok=True)
    for args in (
        ("init", "-q", "-b", "main"),
        ("config", "user.email", "test@example.invalid"),
        ("config", "user.name", "tester"),
    ):
        subprocess.run(
            ["git", "-C", str(ws), *args],
            shell=False,
            check=True,
            capture_output=True,
            text=True,
        )
    (ws / ".gitignore").write_text(".tmp/\n.muse-cipher/\n", encoding="utf-8")
    (ws / "README.txt").write_text("seed\n", encoding="utf-8")
    subprocess.run(
        ["git", "-C", str(ws), "add", "-A"],
        shell=False,
        check=True,
        capture_output=True,
        text=True,
    )
    subprocess.run(
        ["git", "-C", str(ws), "commit", "-q", "-m", "init"],
        shell=False,
        check=True,
        capture_output=True,
        text=True,
    )


class TestStdoutGuard(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_ctx = tempfile.TemporaryDirectory(prefix="cipher-t12-sg-")
        self.tmp = Path(self.tmp_ctx.name)
        self.ws = self.tmp / "Muse Chiper Workspace"
        self.state_home = self.tmp / "state_home"
        self.state_home.mkdir(parents=True, exist_ok=True)
        _init_git_ws(self.ws)

    def tearDown(self) -> None:
        self.tmp_ctx.cleanup()

    def test_25k_output_with_errors_secrets_and_ulid(self) -> None:
        run_id = "run_sg_01"
        diff_guard.capture_diff_baseline(self.ws, self.state_home, run_id)

        sec = _build_runtime_secrets()
        ulid = "01JDPZ8M9N3K5V7W9X2Y4Z6A8B"
        env = {"SERVICE_API_TOKEN": sec["env_tok"]}

        filler = ("INFO: processing step ok without issues.\n" * 650)
        raw_output = (
            f"tx_id={ulid}\n"
            f"secret_a={sec['sk']} secret_b={sec['ghp']} aws={sec['akia']}\n"
            f"Bearer {sec['jwt']}\n"
            f"{sec['pem_raw']}\n"
            f"env_val={sec['env_tok']}\n"
            f"{filler}"
            f"ERROR: primary verification failed at step 1 for tx_id={ulid}\n"
            f"ERROR: secondary assertion mismatch count=3\n"
        )
        self.assertGreater(len(raw_output), 25000)

        res = stdout_guard.capture_and_guard_output(
            output=raw_output,
            workspace=self.ws,
            state_home=self.state_home,
            run_id=run_id,
            label="pytest/runner",
            max_chars=500,
            env=env,
        )

        self.assertTrue(res["truncated"])
        self.assertLessEqual(len(res["context_text"]), 500)
        self.assertEqual(res["taint_state"], "clean")
        self.assertIn("ERROR: primary verification failed", res["context_text"])
        self.assertIn("ERROR: secondary assertion mismatch", res["context_text"])
        self.assertIn(res["basename"], res["context_text"])
        self.assertTrue(res["rel_path"].startswith(".tmp/run_logs/clean/"))

        log_path = self.ws / res["rel_path"]
        self.assertTrue(log_path.is_file())
        self.assertEqual(log_path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(log_path.parent.stat().st_mode & 0o777, 0o700)

        log_text = log_path.read_text(encoding="utf-8")
        self.assertTrue(log_text.startswith(f"# taint_state: clean\n# run_id: {run_id}\n\n"))
        for k, val in sec.items():
            self.assertNotIn(val, log_text, f"secret {k} leaked to log")
            self.assertNotIn(val, res["context_text"], f"secret {k} leaked to context")
        self.assertIn(ulid, log_text)
        self.assertIn(ulid, res["context_text"])

        manifest_path = self.state_home / "runs" / run_id / "run_logs_manifest.json"
        self.assertTrue(manifest_path.is_file())
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(manifest["taint_state"], "clean")
        self.assertEqual(len(manifest["logs"]), 1)
        self.assertEqual(manifest["logs"][0]["basename"], res["basename"])
        self.assertEqual(manifest["logs"][0]["rel_path"], res["rel_path"])
        self.assertEqual(len(manifest["logs"][0]["sha256"]), 64)

        dg = diff_guard.verify_and_enforce_diff(self.ws, self.state_home, run_id, unlocked=False)
        self.assertTrue(dg["ok"], dg)

        # Second call increments sequence and keeps short output untruncated
        res2 = stdout_guard.capture_and_guard_output(
            output="all good",
            workspace=self.ws,
            state_home=self.state_home,
            run_id=run_id,
            label="check",
        )
        self.assertFalse(res2["truncated"])
        self.assertEqual(res2["context_text"], "all good")
        self.assertIn("_0002_", res2["basename"])


class TestHostReadConfinement(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_ctx = tempfile.TemporaryDirectory(prefix="cipher-t12-hr-")
        self.tmp = Path(self.tmp_ctx.name)
        self.ws = self.tmp / "ws space"
        self.state_home = self.tmp / "state_home"
        self.state_home.mkdir(parents=True, exist_ok=True)
        _init_git_ws(self.ws)
        self.run_id = "run_hr_01"
        diff_guard.capture_diff_baseline(self.ws, self.state_home, self.run_id)

    def tearDown(self) -> None:
        self.tmp_ctx.cleanup()

    def test_rejects_traversal_hidden_nul_and_invalid_bucket(self) -> None:
        for bad in ("", "../secret", "a/b.log", "a\\b.log", ".hidden", "x\x00y", ".."):
            with self.assertRaises(ValueError):
                read_run_log(bad, workspace=self.ws, state_home=self.state_home, run_id=self.run_id)
            with self.assertRaises(ValueError):
                read_artifact(bad, workspace=self.ws, state_home=self.state_home, run_id=self.run_id)

        with self.assertRaises(ValueError):
            read_run_log(
                "ok.log",
                workspace=self.ws,
                state_home=self.state_home,
                run_id=self.run_id,
                bucket="other",
            )

    def test_rejects_symlink_and_fifo_without_hang(self) -> None:
        log_clean = self.ws / ".tmp" / "run_logs" / "clean"
        art_clean = self.ws / ".muse-cipher" / "artifacts" / "clean"
        log_clean.mkdir(parents=True, exist_ok=True)
        art_clean.mkdir(parents=True, exist_ok=True)

        outside = self.tmp / "outside.txt"
        outside.write_text("secret outside", encoding="utf-8")

        # Symlink in clean log dir
        sym_log = log_clean / "sym.log"
        os.symlink(outside, sym_log)
        with self.assertRaises(ValueError):
            read_run_log("sym.log", workspace=self.ws, state_home=self.state_home, run_id=self.run_id)

        # Internal symlink inside same dir (also rejected by O_NOFOLLOW)
        real_art = art_clean / "real.md"
        real_art.write_text("hello", encoding="utf-8")
        sym_art = art_clean / "alias.md"
        os.symlink(real_art, sym_art)
        with self.assertRaises(ValueError):
            read_artifact("alias.md", workspace=self.ws, state_home=self.state_home, run_id=self.run_id)

        # FIFO anti-DoS: must fail fast (< 1.0s) without writer
        fifo_log = log_clean / "pipe.log"
        os.mkfifo(fifo_log)
        t0 = time.monotonic()
        with self.assertRaises(ValueError):
            read_run_log("pipe.log", workspace=self.ws, state_home=self.state_home, run_id=self.run_id)
        elapsed_log = time.monotonic() - t0
        self.assertLess(elapsed_log, 1.0)

        fifo_art = art_clean / "pipe.md"
        os.mkfifo(fifo_art)
        t1 = time.monotonic()
        with self.assertRaises(ValueError):
            read_artifact("pipe.md", workspace=self.ws, state_home=self.state_home, run_id=self.run_id)
        elapsed_art = time.monotonic() - t1
        self.assertLess(elapsed_art, 1.0)

    def test_lookup_tainted_first_propagates_taint_relocates_and_rescrubs(self) -> None:
        sec = _build_runtime_secrets()

        # Create clean log via stdout_guard & clean artifact
        clean_res = stdout_guard.capture_and_guard_output(
            output="clean line 1",
            workspace=self.ws,
            state_home=self.state_home,
            run_id=self.run_id,
            label="clean_step",
        )
        art_clean_dir = self.ws / ".muse-cipher" / "artifacts" / "clean"
        art_clean_dir.mkdir(parents=True, exist_ok=True)
        clean_art = art_clean_dir / f"sub_{self.run_id}_plan.md"
        clean_art.write_text("---\ntaint_state: clean\n---\nplan body\n", encoding="utf-8")

        # Also plant a tainted artifact with raw secret & same-named tainted log vs clean log
        art_tainted_dir = self.ws / ".muse-cipher" / "artifacts" / "tainted"
        art_tainted_dir.mkdir(parents=True, exist_ok=True)
        tainted_art = art_tainted_dir / "shared.md"
        tainted_art.write_text(
            f"---\ntaint_state: tainted_external\n---\nfrom tainted token={sec['ghp']}\n",
            encoding="utf-8",
        )
        clean_shared_art = art_clean_dir / "shared.md"
        clean_shared_art.write_text("from clean\n", encoding="utf-8")

        diff_guard.refresh_diff_baseline(self.ws, self.state_home, self.run_id)
        self.assertEqual(home_resolver.read_taint(self.state_home, self.run_id), "clean")

        # Reading shared.md with bucket=None MUST pick tainted/ first, raise taint, relocate clean files, and scrub
        res = read_artifact(
            "shared.md",
            workspace=self.ws,
            state_home=self.state_home,
            run_id=self.run_id,
        )
        self.assertEqual(res["bucket"], "tainted")
        self.assertEqual(res["taint_state"], "tainted_external")
        self.assertIn("from tainted", res["content"])
        self.assertNotIn("from clean", res["content"])
        self.assertNotIn(sec["ghp"], res["content"])

        self.assertEqual(home_resolver.read_taint(self.state_home, self.run_id), "tainted_external")
        # Clean log & clean artifact for this run_id were relocated to tainted/
        self.assertFalse((self.ws / clean_res["rel_path"]).exists())
        self.assertTrue((self.ws / ".tmp" / "run_logs" / "tainted" / clean_res["basename"]).is_file())
        self.assertFalse(clean_art.exists())
        self.assertTrue((art_tainted_dir / clean_art.name).is_file())

        # Baseline was refreshed automatically inside raise_taint
        dg = diff_guard.verify_and_enforce_diff(self.ws, self.state_home, self.run_id, unlocked=False)
        self.assertTrue(dg["ok"], dg)

    def test_clean_file_with_tainted_header_triggers_raise_taint_and_scrub(self) -> None:
        sec = _build_runtime_secrets()
        log_clean_dir = self.ws / ".tmp" / "run_logs" / "clean"
        log_clean_dir.mkdir(parents=True, exist_ok=True)
        sneaky_name = f"{self.run_id}_0001_sneaky.log"
        (log_clean_dir / sneaky_name).write_text(
            f"# taint_state: tainted_external\n# run_id: {self.run_id}\n\nleaked={sec['sk']}\n",
            encoding="utf-8",
        )
        diff_guard.refresh_diff_baseline(self.ws, self.state_home, self.run_id)

        out = read_run_log(
            sneaky_name,
            workspace=self.ws,
            state_home=self.state_home,
            run_id=self.run_id,
        )
        self.assertEqual(out["taint_state"], "tainted_external")
        self.assertNotIn(sec["sk"], out["content"])
        self.assertEqual(home_resolver.read_taint(self.state_home, self.run_id), "tainted_external")
        self.assertTrue((self.ws / ".tmp" / "run_logs" / "tainted" / sneaky_name).is_file())


class TestFetchWeb(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_ctx = tempfile.TemporaryDirectory(prefix="cipher-t12-fw-")
        self.tmp = Path(self.tmp_ctx.name)
        self.ws = self.tmp / "ws"
        self.state_home = self.tmp / "state_home"
        self.state_home.mkdir(parents=True, exist_ok=True)
        _init_git_ws(self.ws)
        self.run_id = "run_fw_01"
        diff_guard.capture_diff_baseline(self.ws, self.state_home, self.run_id)

    def tearDown(self) -> None:
        self.tmp_ctx.cleanup()

    def test_rejects_disallowed_schemes(self) -> None:
        for bad_url in ("file:///etc/passwd", "ftp://example.invalid/a", "javascript:alert(1)", "not-a-url"):
            with self.assertRaises(ValueError):
                fetch_url(
                    bad_url,
                    workspace=self.ws,
                    state_home=self.state_home,
                    run_id=self.run_id,
                    opener=lambda u, timeout=10: None,
                )

    def test_offline_opener_raises_taint_and_scrubs(self) -> None:
        sec = _build_runtime_secrets()

        # Pre-existing clean log should be relocated to tainted/ when fetch_url runs
        pre = stdout_guard.capture_and_guard_output(
            output="before fetch",
            workspace=self.ws,
            state_home=self.state_home,
            run_id=self.run_id,
            label="pre",
        )
        self.assertEqual(home_resolver.read_taint(self.state_home, self.run_id), "clean")

        class _FakeResp:
            status = 200

            def __init__(self, body: bytes) -> None:
                self._body = body

            def __enter__(self) -> "_FakeResp":
                return self

            def __exit__(self, *args: object) -> None:
                return None

            def read(self) -> bytes:
                return self._body

        def fake_opener(url: str, timeout: int = 10) -> _FakeResp:
            payload = f"<html>hello from {url} token={sec['ghp']}</html>".encode("utf-8")
            return _FakeResp(payload)

        res = fetch_url(
            "https://example.invalid/docs",
            workspace=self.ws,
            state_home=self.state_home,
            run_id=self.run_id,
            opener=fake_opener,
        )

        self.assertEqual(res["status"], 200)
        self.assertEqual(res["taint_state"], "tainted_external")
        self.assertEqual(home_resolver.read_taint(self.state_home, self.run_id), "tainted_external")
        self.assertTrue(res["rel_path"].startswith(".tmp/run_logs/tainted/"))
        self.assertNotIn(sec["ghp"], res["context_text"])
        self.assertNotIn(sec["ghp"], (self.ws / res["rel_path"]).read_text(encoding="utf-8"))

        # Prior clean log relocated
        self.assertFalse((self.ws / pre["rel_path"]).exists())
        self.assertTrue((self.ws / ".tmp" / "run_logs" / "tainted" / pre["basename"]).is_file())

        dg = diff_guard.verify_and_enforce_diff(self.ws, self.state_home, self.run_id, unlocked=False)
        self.assertTrue(dg["ok"], dg)


class TestSearchToolsAndCollectors(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_ctx = tempfile.TemporaryDirectory(prefix="cipher-t12-st-")
        self.tmp = Path(self.tmp_ctx.name)
        self.ws = self.tmp / "ws"
        self.ws.mkdir(parents=True, exist_ok=True)
        (self.ws / ".muse-cipher").mkdir(parents=True, exist_ok=True)
        (self.ws / ".muse-cipher" / "INDEX.md").write_text(
            "# Workspace Index\n"
            "## Core\n"
            "- `alpha_module`: Handles alpha pipeline (`src/alpha.py` lines 1-40)\n"
            "| `beta_helper` | Formats beta tokens (`src/beta.py`) |\n",
            encoding="utf-8",
        )
        (self.ws / "src").mkdir(parents=True, exist_ok=True)
        (self.ws / "src" / "alpha.py").write_text(
            "line1\ndef alpha_entry():\n    return 'ALPHA_TOKEN'\nline4\nline5\n",
            encoding="utf-8",
        )
        (self.ws / "src" / "notes.md").write_text("ALPHA_TOKEN in markdown\n", encoding="utf-8")

    def tearDown(self) -> None:
        self.tmp_ctx.cleanup()

    def test_search_tools_progressive_disclosure_and_sources(self) -> None:
        self.assertGreaterEqual(len(TOOL_CATALOG), 5)

        with self.assertRaises(ValueError):
            search_tools.search_tools("read", detail="invalid")

        # 1. Local tools at detail="name", "summary", "full"
        r_name = search_tools.search_tools("read_run_log", detail="name", workspace=self.ws)
        self.assertGreaterEqual(len(r_name), 1)
        self.assertEqual(r_name[0]["name"], "read_run_log")
        self.assertEqual(r_name[0]["source"], "local_tool")
        self.assertNotIn("summary", r_name[0])
        self.assertNotIn("schema", r_name[0])

        r_sum = search_tools.search_tools("read_run_log", detail="summary", workspace=self.ws)
        self.assertIn("summary", r_sum[0])
        self.assertNotIn("schema", r_sum[0])

        r_full = search_tools.search_tools("read_run_log", detail="full", workspace=self.ws)
        self.assertIn("summary", r_full[0])
        self.assertIn("schema", r_full[0])
        self.assertIn("path", r_full[0])

        # 2. L3 INDEX.md entries
        r_l3 = search_tools.search_tools("alpha_module", detail="full", workspace=self.ws)
        self.assertTrue(any(item["source"] == "l3_index" and item["name"] == "alpha_module" for item in r_l3))
        r_l3_table = search_tools.search_tools("beta_helper", detail="summary", workspace=self.ws)
        self.assertTrue(any(item["source"] == "l3_index" and item["name"] == "beta_helper" for item in r_l3_table))

        # 3. skills/router/registry.json (248 entries) loaded on-demand
        r_reg = search_tools.search_tools("platformio", detail="full", workspace=self.ws)
        self.assertTrue(any(item["source"] == "skill_registry" and item["name"] == "platformio" for item in r_reg))
        r_reg2 = search_tools.search_tools("superpowers", detail="summary", workspace=self.ws)
        self.assertTrue(any(item["source"] == "skill_registry" and "superpowers" in item["name"] for item in r_reg2))

    def test_read_file_slice_and_collectors(self) -> None:
        alpha = self.ws / "src" / "alpha.py"
        sliced = search_tools.read_file_slice(alpha, 2, 3)
        self.assertEqual(sliced, "def alpha_entry():\n    return 'ALPHA_TOKEN'")

        truncated_slice = search_tools.read_file_slice(alpha, 1, 5, max_chars=25)
        self.assertLessEqual(len(truncated_slice), 25)

        lines = read_file_lines(alpha, start=2, end=4)
        self.assertEqual(lines, "def alpha_entry():\n    return 'ALPHA_TOKEN'\nline4")

        with self.assertRaises(ValueError):
            read_file_lines(alpha, start=0, end=2)
        with self.assertRaises(ValueError):
            read_file_lines(alpha, start=4, end=2)

        # Pure Python fallback (force shutil.which -> None)
        with mock.patch("cipher.action_interface.tools.collectors.shutil.which", return_value=None):
            m_all = rg_search("ALPHA_TOKEN", self.ws)
            self.assertEqual(len(m_all), 2)
            m_py = rg_search("ALPHA_TOKEN", self.ws, glob="*.py")
            self.assertEqual(len(m_py), 1)
            self.assertEqual(m_py[0]["path"], "src/alpha.py")
            self.assertEqual(m_py[0]["line"], 3)

        # Mocked rg invocation enforces shell=False
        fake_proc = subprocess.CompletedProcess(
            args=["rg"],
            returncode=0,
            stdout="./src/alpha.py:3:    return 'ALPHA_TOKEN'\n",
            stderr="",
        )
        with (
            mock.patch("cipher.action_interface.tools.collectors.shutil.which", return_value="/usr/bin/rg"),
            mock.patch("cipher.action_interface.tools.collectors.subprocess.run", return_value=fake_proc) as run_mock,
        ):
            m_rg = rg_search("ALPHA_TOKEN", self.ws, glob="*.py", max_matches=5)
            self.assertEqual(len(m_rg), 1)
            self.assertEqual(m_rg[0]["path"], "src/alpha.py")
            self.assertFalse(run_mock.call_args.kwargs.get("shell", True))

        with self.assertRaises(ValueError):
            rg_search("[unclosed", self.ws)


if __name__ == "__main__":
    unittest.main(verbosity=2)
