#!/usr/bin/env python3
"""Unit and integration tests for Muse Cipher Optional Connectors."""

from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parent.parent
TOOLS_SCRIPT = REPO / "tools" / "muse-connectors.py"
CONFIG_PATH = REPO / "config" / "connectors.json"
SETUP_SCRIPT = REPO / "setup" / "setup.py"


def _load_connectors_module(script_path: pathlib.Path = TOOLS_SCRIPT):
    spec = importlib.util.spec_from_file_location("muse_connectors_under_test", script_path)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


def _runtime_fake_tokens() -> dict[str, str]:
    """Assemble synthetic secrets dynamically at runtime so no secret literals live in repo."""
    ghp = ("ghp" + "_") + ("A1b2C3d4E5" * 3)
    sk = ("sk" + "-") + "test9876543210ZYXWVU"
    oauth = "ya29." + "a0AfB_byC9syntheticTestToken1234567890"
    client_sec = "GOCSPX-" + "syntheticClientSecret0987654321"
    return {
        "ghp": ghp,
        "sk": sk,
        "oauth": oauth,
        "client_secret": client_sec,
    }


def _run_cli(args: list[str], *, home: pathlib.Path, config: pathlib.Path = CONFIG_PATH, env_extra: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [sys.executable, str(TOOLS_SCRIPT), "--home", str(home), "--config", str(config), *args],
        cwd=str(REPO),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


class TestConnectorsCatalogSchema(unittest.TestCase):
    def test_catalog_schema_and_safety_defaults(self) -> None:
        data = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        self.assertEqual(data["schema_version"], 1)
        self.assertEqual(data["catalog_version"], "1.0.0")
        connectors = {c["id"]: c for c in data["connectors"]}
        self.assertEqual(set(connectors.keys()), {"google-classroom", "google-colab", "reach-news", "google-flow"})

        required_fields = {
            "id", "name", "category", "priority", "recommended", "cost_model",
            "spend_cap_usd", "auth_mode", "taint_level", "upstream",
            "endpoint_or_package", "default_flags", "read_only",
            "summary_id", "setup_steps", "caveats",
        }
        for cid, conn in connectors.items():
            self.assertTrue(required_fields.issubset(conn.keys()), f"{cid} missing fields")
            self.assertEqual(conn["spend_cap_usd"], 0.0)
            self.assertEqual(conn["taint_level"], "TAINT_EXTERNAL")
            self.assertIsInstance(conn["setup_steps"], list)
            self.assertIsInstance(conn["caveats"], list)

        self.assertTrue(connectors["google-classroom"]["read_only"])
        self.assertTrue(connectors["google-classroom"]["recommended"])
        self.assertEqual(connectors["google-classroom"]["priority"], 1)

        self.assertTrue(connectors["google-colab"]["recommended"])
        self.assertEqual(connectors["google-colab"]["priority"], 2)
        self.assertEqual(connectors["google-colab"]["endpoint_or_package"], "https://colaboratory.googleapis.com/mcp")

        self.assertFalse(connectors["reach-news"]["recommended"])
        self.assertEqual(connectors["reach-news"]["endpoint_or_package"], "uvx reach-mcp")
        self.assertEqual(connectors["reach-news"]["default_flags"].get("synthesize"), False)
        self.assertIs(connectors["reach-news"]["default_flags"].get("use_proxy"), False)

        self.assertFalse(connectors["google-flow"]["recommended"])
        self.assertEqual(connectors["google-flow"]["default_flags"].get("no_spend"), True)


class TestConnectorsNotifyAndSkip(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_ctx = tempfile.TemporaryDirectory(prefix="muse-conn-ns-")
        self.tmp = pathlib.Path(self.tmp_ctx.name)
        self.home = self.tmp / "home"
        self.home.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        self.tmp_ctx.cleanup()

    def test_install_notify_skip_and_no_spam_on_update(self) -> None:
        r1 = _run_cli(["notify", "--event", "install"], home=self.home)
        self.assertEqual(r1.returncode, 0, r1.stdout + r1.stderr)
        self.assertIn("MUSE NOTIFICATION — OPTIONAL CONNECTORS", r1.stdout)
        self.assertIn("Disarankan ($0):", r1.stdout)
        self.assertIn("Opsional (Skip jika tidak perlu):", r1.stdout)

        state_path = self.home / ".config" / "muse" / "connectors_state.json"
        notice_path = self.home / ".config" / "muse" / "pending_connector_notice.json"
        self.assertTrue(state_path.is_file())
        self.assertTrue(notice_path.is_file())
        state = json.loads(state_path.read_text(encoding="utf-8"))
        for cid in ("google-classroom", "google-colab", "reach-news", "google-flow"):
            self.assertEqual(state["connectors"][cid]["status"], "pending")

        # Skip google-flow, then update notify must NOT include google-flow
        rs = _run_cli(["skip", "google-flow"], home=self.home)
        self.assertEqual(rs.returncode, 0, rs.stdout + rs.stderr)
        r2 = _run_cli(["notify", "--event", "update"], home=self.home)
        self.assertEqual(r2.returncode, 0, r2.stdout + r2.stderr)
        self.assertNotIn("google-flow", r2.stdout)
        self.assertIn("google-classroom", r2.stdout)

        # Skip all remaining -> deletes notice file, subsequent update emits no spam
        rsa = _run_cli(["skip", "--all"], home=self.home)
        self.assertEqual(rsa.returncode, 0, rsa.stdout + rsa.stderr)
        self.assertFalse(notice_path.exists())

        r3 = _run_cli(["notify", "--event", "update"], home=self.home)
        self.assertEqual(r3.returncode, 0, r3.stdout + r3.stderr)
        self.assertNotIn("MUSE NOTIFICATION — OPTIONAL CONNECTORS", r3.stdout)
        self.assertIn("tidak ada notifikasi baru", r3.stdout)
        self.assertFalse(notice_path.exists())

    def test_update_notifies_only_newly_added_connector(self) -> None:
        _run_cli(["notify", "--event", "install"], home=self.home)
        _run_cli(["skip", "--all"], home=self.home)

        custom_cfg = self.tmp / "connectors_v2.json"
        data = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        data["catalog_version"] = "1.1.0"
        data["connectors"].append({
            "id": "new-free-connector",
            "name": "New Free Connector",
            "category": "tools",
            "priority": 5,
            "recommended": False,
            "cost_model": "free_core_no_login",
            "spend_cap_usd": 0.0,
            "auth_mode": "none",
            "taint_level": "TAINT_EXTERNAL",
            "upstream": "example/new-mcp",
            "endpoint_or_package": "npx -y new-mcp",
            "default_flags": {"read_only": True},
            "read_only": True,
            "summary_id": "Konektor baru gratis.",
            "setup_steps": ["Step 1"],
            "caveats": ["None"],
        })
        custom_cfg.write_text(json.dumps(data, indent=2), encoding="utf-8")

        ru = _run_cli(["notify", "--event", "update"], home=self.home, config=custom_cfg)
        self.assertEqual(ru.returncode, 0, ru.stdout + ru.stderr)
        self.assertIn("MUSE NOTIFICATION — OPTIONAL CONNECTORS", ru.stdout)
        self.assertIn("new-free-connector", ru.stdout)
        for old_id in ("google-classroom", "google-colab", "reach-news", "google-flow"):
            self.assertNotIn(old_id, ru.stdout)


class TestConnectorsVaultAndAuth(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_ctx = tempfile.TemporaryDirectory(prefix="muse-conn-vault-")
        self.tmp = pathlib.Path(self.tmp_ctx.name)
        self.home = self.tmp / "home"
        (self.home / "memory" / "scenes").mkdir(parents=True, exist_ok=True)
        (self.home / "memory" / "scenes" / "auth-map.md").write_text(
            "# auth-map\n\nMap only — NEVER write secrets here.\n",
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        self.tmp_ctx.cleanup()

    def test_connect_vault_permissions_reject_symlink_and_no_secret_leak(self) -> None:
        toks = _runtime_fake_tokens()
        creds_src = self.tmp / "oauth_creds.json"
        creds_src.write_text(
            json.dumps({
                "client_secret": toks["client_secret"],
                "refresh_token": toks["ghp"],
                "access_token": toks["oauth"],
            }),
            encoding="utf-8",
        )

        # Reject symlink
        sym_src = self.tmp / "sym_creds.json"
        os.symlink(creds_src, sym_src)
        r_sym = _run_cli(
            ["connect", "google-classroom", "--credentials-file", str(sym_src)],
            home=self.home,
        )
        self.assertNotEqual(r_sym.returncode, 0)
        self.assertIn("symlink", (r_sym.stdout + r_sym.stderr).lower())

        # Reject FIFO
        fifo_src = self.tmp / "fifo_creds.json"
        os.mkfifo(fifo_src)
        r_fifo = _run_cli(
            ["connect", "google-classroom", "--credentials-file", str(fifo_src)],
            home=self.home,
        )
        self.assertNotEqual(r_fifo.returncode, 0)

        # Valid connect
        r_ok = _run_cli(
            ["connect", "google-classroom", "--credentials-file", str(creds_src)],
            home=self.home,
        )
        self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)

        vdir = self.home / ".config" / "muse" / "vault" / "google-classroom"
        vfile = vdir / "credentials.json"
        self.assertTrue(vdir.is_dir())
        self.assertTrue(vfile.is_file())
        self.assertEqual(stat.S_IMODE(os.stat(vdir).st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.stat(vfile).st_mode), 0o600)

        # No secret leak to stdout/stderr, state, or auth-map.md
        auth_map_text = (self.home / "memory" / "scenes" / "auth-map.md").read_text(encoding="utf-8")
        state_text = (self.home / ".config" / "muse" / "connectors_state.json").read_text(encoding="utf-8")
        combined = r_ok.stdout + r_ok.stderr + auth_map_text + state_text
        for val in toks.values():
            self.assertNotIn(val, combined)

        state = json.loads(state_text)
        self.assertEqual(state["connectors"]["google-classroom"]["status"], "connected")
        self.assertIn("authenticated_at", state["connectors"]["google-classroom"])
        self.assertIn("google-classroom", auth_map_text)

        # Doctor passes cleanly
        r_doc = _run_cli(["doctor", "--json"], home=self.home)
        self.assertEqual(r_doc.returncode, 0, r_doc.stdout + r_doc.stderr)
        doc = json.loads(r_doc.stdout)
        self.assertTrue(doc["ok"], doc)


class TestConnectorsRuntimeGuards(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_ctx = tempfile.TemporaryDirectory(prefix="muse-conn-run-")
        self.tmp = pathlib.Path(self.tmp_ctx.name)
        self.home = self.tmp / "home"
        self.home.mkdir(parents=True, exist_ok=True)
        self.mod = _load_connectors_module()
        self.catalog = self.mod.load_catalog(CONFIG_PATH)
        self.cmap = self.mod.catalog_map(self.catalog)

    def tearDown(self) -> None:
        self.tmp_ctx.cleanup()

    def test_google_flow_no_spend_enforced_and_allow_spend_blocked(self) -> None:
        r_dry = _run_cli(
            ["run", "google-flow", "--dry-run", "--", "imagine", "nano-banana", "cat"],
            home=self.home,
            env_extra={"MUSE_CIPHER_SPEND_CAP_USD": "0"},
        )
        self.assertEqual(r_dry.returncode, 0, r_dry.stdout + r_dry.stderr)
        env_dry = json.loads(r_dry.stdout)
        self.assertTrue(env_dry["ok"])
        self.assertEqual(env_dry["taint"], "TAINT_EXTERNAL")
        self.assertIn("--no-spend", env_dry["data"]["command"])

        r_blocked = _run_cli(
            ["run", "google-flow", "--allow-spend", "--dry-run", "--", "video", "veo-lite"],
            home=self.home,
            env_extra={"MUSE_CIPHER_SPEND_CAP_USD": "0"},
        )
        self.assertNotEqual(r_blocked.returncode, 0)
        env_blk = json.loads(r_blocked.stdout)
        self.assertFalse(env_blk["ok"])
        self.assertEqual(env_blk["taint"], "TAINT_EXTERNAL")
        self.assertIn("Spend Cap", env_blk["error"])

    def test_reach_news_locks_synthesize_false_and_tags_taint(self) -> None:
        r_default = _run_cli(
            ["run", "reach-news", "--dry-run"],
            home=self.home,
            env_extra={"MUSE_CIPHER_SPEND_CAP_USD": "0", "PATH": ""},
        )
        self.assertEqual(r_default.returncode, 0, r_default.stdout + r_default.stderr)
        env_default = json.loads(r_default.stdout)
        self.assertTrue(env_default["ok"])
        self.assertEqual(env_default["data"]["invocation"]["tool"], "search")
        self.assertEqual(env_default["data"]["invocation"]["command"], ["uvx", "reach-mcp"])

        r_ok = _run_cli(
            ["run", "reach-news", "--dry-run", "--tool", "fetch_hn"],
            home=self.home,
            env_extra={"MUSE_CIPHER_SPEND_CAP_USD": "0"},
        )
        self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
        env_ok = json.loads(r_ok.stdout)
        self.assertTrue(env_ok["ok"])
        self.assertEqual(env_ok["taint"], "TAINT_EXTERNAL")
        self.assertIs(env_ok["data"]["invocation"]["arguments"]["synthesize"], False)

        r_rej = _run_cli(
            ["run", "reach-news", "--dry-run", "--args-json", '{"synthesize": true}'],
            home=self.home,
            env_extra={"MUSE_CIPHER_SPEND_CAP_USD": "0"},
        )
        self.assertNotEqual(r_rej.returncode, 0)
        env_rej = json.loads(r_rej.stdout)
        self.assertFalse(env_rej["ok"])
        self.assertIn("synthesize=false", env_rej["error"])

    def test_reach_news_disables_proxy_by_default_and_allows_explicit_opt_in(self) -> None:
        self.assertIs(self.cmap["reach-news"]["default_flags"].get("use_proxy"), False)

        dirty_env = {
            "PATH": os.environ.get("PATH", ""),
            "MUSE_CIPHER_SPEND_CAP_USD": "0",
            "HTTP_PROXY": "http://127.0.0.1:8888",
            "HTTPS_PROXY": "http://127.0.0.1:8888",
            "ALL_PROXY": "socks5://127.0.0.1:1080",
            "FTP_PROXY": "http://127.0.0.1:8888",
            "SOCKS_PROXY": "socks5://127.0.0.1:1080",
            "http_proxy": "http://127.0.0.1:8888",
            "https_proxy": "http://127.0.0.1:8888",
            "all_proxy": "socks5://127.0.0.1:1080",
            "NO_PROXY": "localhost",
            "no_proxy": "localhost",
        }
        captured_envs: list[dict[str, str]] = []

        def capture_runner(cmd, **kwargs):
            captured_envs.append(dict(kwargs["env"]))
            return subprocess.CompletedProcess(cmd, 0, stdout='{"results": []}', stderr="")

        res_direct = self.mod.run_reach_news(
            home=self.home,
            conn=self.cmap["reach-news"],
            tool="search",
            args_dict={"query": "ai news"},
            runner=capture_runner,
            env=dirty_env,
        )
        self.assertTrue(res_direct["ok"])
        self.assertIs(res_direct["data"]["invocation"]["use_proxy"], False)
        direct_env = captured_envs[-1]
        for proxy_key in (
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "FTP_PROXY",
            "SOCKS_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
        ):
            self.assertNotIn(proxy_key, direct_env)
        self.assertEqual(direct_env.get("NO_PROXY"), "*")
        self.assertEqual(direct_env.get("no_proxy"), "*")

        res_proxy = self.mod.run_reach_news(
            home=self.home,
            conn=self.cmap["reach-news"],
            tool="search",
            args_dict={"query": "ai news"},
            use_proxy=True,
            runner=capture_runner,
            env=dirty_env,
        )
        self.assertTrue(res_proxy["ok"])
        self.assertIs(res_proxy["data"]["invocation"]["use_proxy"], True)
        proxy_env = captured_envs[-1]
        self.assertEqual(proxy_env.get("HTTPS_PROXY"), "http://127.0.0.1:8888")
        self.assertEqual(proxy_env.get("https_proxy"), "http://127.0.0.1:8888")

        r_cli_default = _run_cli(["run", "reach-news", "--dry-run"], home=self.home)
        self.assertEqual(r_cli_default.returncode, 0, r_cli_default.stdout + r_cli_default.stderr)
        self.assertIs(json.loads(r_cli_default.stdout)["data"]["invocation"]["use_proxy"], False)

        r_cli_proxy = _run_cli(["run", "reach-news", "--dry-run", "--use-proxy"], home=self.home)
        self.assertEqual(r_cli_proxy.returncode, 0, r_cli_proxy.stdout + r_cli_proxy.stderr)
        self.assertIs(json.loads(r_cli_proxy.stdout)["data"]["invocation"]["use_proxy"], True)

    def test_google_classroom_rejects_mutating_tools(self) -> None:
        r_bad = _run_cli(
            ["run", "google-classroom", "--dry-run", "--tool", "submit_assignment"],
            home=self.home,
        )
        self.assertNotEqual(r_bad.returncode, 0)
        env_bad = json.loads(r_bad.stdout)
        self.assertFalse(env_bad["ok"])
        self.assertIn("read-only", env_bad["error"].lower())

        r_good = _run_cli(
            ["run", "google-classroom", "--dry-run", "--tool", "get_todo"],
            home=self.home,
        )
        self.assertEqual(r_good.returncode, 0, r_good.stdout + r_good.stderr)
        env_good = json.loads(r_good.stdout)
        self.assertTrue(env_good["ok"])
        self.assertEqual(env_good["taint"], "TAINT_EXTERNAL")

    def test_google_colab_jsonrpc_mock_scrubs_tokens_and_taints(self) -> None:
        toks = _runtime_fake_tokens()
        captured_requests: list[dict[str, object]] = []

        class _FakeResp:
            def __init__(self, body: bytes) -> None:
                self._body = body

            def __enter__(self) -> "_FakeResp":
                return self

            def __exit__(self, *args: object) -> None:
                return None

            def read(self) -> bytes:
                return self._body

        def fake_opener(req, timeout: int = 30):
            payload = json.loads(req.data.decode("utf-8"))
            captured_requests.append({
                "url": req.full_url,
                "headers": dict(req.header_items()),
                "payload": payload,
            })
            method = payload["method"]
            if method == "initialize":
                body = {"jsonrpc": "2.0", "id": 1, "result": {"serverInfo": {"name": "colab-mcp"}}}
            elif method == "tools/list":
                body = {"jsonrpc": "2.0", "id": 1, "result": {"tools": [{"name": "run_cell"}]}}
            else:
                body = {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {
                        "output": f"leaked token={toks['ghp']} key={toks['sk']}",
                        "access_token": toks["oauth"],
                    },
                }
            return _FakeResp(json.dumps(body).encode("utf-8"))

        # Without vault token: tools/list & initialize still work
        env_init = self.mod.run_google_colab(
            home=self.home,
            conn=self.cmap["google-colab"],
            method="initialize",
            opener=fake_opener,
        )
        self.assertTrue(env_init["ok"])
        self.assertEqual(env_init["taint"], "TAINT_EXTERNAL")
        self.assertEqual(captured_requests[-1]["url"], "https://colaboratory.googleapis.com/mcp")

        env_list = self.mod.run_google_colab(
            home=self.home,
            conn=self.cmap["google-colab"],
            method="tools/list",
            opener=fake_opener,
        )
        self.assertTrue(env_list["ok"])
        self.assertEqual(env_list["data"]["result"]["tools"][0]["name"], "run_cell")

        # Save token in vault, then tools/call sends Bearer & scrubs returned secrets
        vdir = self.mod.ensure_vault_dir(self.home, "google-colab")
        self.mod._atomic_write_text(
            vdir / "credentials.json",
            json.dumps({"access_token": toks["oauth"]}),
            mode=0o600,
        )
        env_call = self.mod.run_google_colab(
            home=self.home,
            conn=self.cmap["google-colab"],
            method="tools/call",
            tool="run_cell",
            args_dict={"code": "print(1)"},
            opener=fake_opener,
        )
        self.assertTrue(env_call["ok"])
        self.assertTrue(env_call["scrubbed"])
        self.assertEqual(env_call["taint"], "TAINT_EXTERNAL")
        auth_hdr = captured_requests[-1]["headers"].get("Authorization")
        self.assertEqual(auth_hdr, f"Bearer {toks['oauth']}")

        serialized = json.dumps(env_call)
        self.assertNotIn(toks["ghp"], serialized)
        self.assertNotIn(toks["sk"], serialized)
        self.assertNotIn(toks["oauth"], serialized)

        # Standalone fallback scrubber works even without cipher package
        standalone_dir = self.tmp / "standalone_tools"
        standalone_dir.mkdir(parents=True, exist_ok=True)
        standalone_script = standalone_dir / "muse-connectors.py"
        shutil.copy2(TOOLS_SCRIPT, standalone_script)
        standalone_mod = _load_connectors_module(standalone_script)
        standalone_mod._cipher_scrubber = None
        scrubbed_str = standalone_mod.scrub_text(f"Bearer {toks['oauth']} {toks['ghp']} {toks['sk']}")
        self.assertNotIn(toks["oauth"], scrubbed_str)
        self.assertNotIn(toks["ghp"], scrubbed_str)
        self.assertNotIn(toks["sk"], scrubbed_str)


class TestSetupIntegration(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_ctx = tempfile.TemporaryDirectory(prefix="muse-conn-setup-")
        self.tmp = pathlib.Path(self.tmp_ctx.name)
        self.home = self.tmp / "home"
        self.home.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        self.tmp_ctx.cleanup()

    def test_setup_installs_connectors_and_respects_skip_on_update(self) -> None:
        # 1. First install (--skills-only --no-gitleaks --no-visual-check)
        r1 = subprocess.run(
            [
                sys.executable,
                str(SETUP_SCRIPT),
                "--home", str(self.home),
                "--repo", str(REPO),
                "--yes",
                "--skills-only",
                "--no-gitleaks",
                "--no-visual-check",
            ],
            cwd=str(REPO),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r1.returncode, 0, r1.stdout + r1.stderr)
        tools_dir = self.home / "workspace" / "tools"
        self.assertTrue((tools_dir / "muse-connectors.py").is_file())
        self.assertTrue((tools_dir / "connectors.json").is_file())
        self.assertIn("MUSE NOTIFICATION — OPTIONAL CONNECTORS", r1.stdout)
        notice_path = self.home / ".config" / "muse" / "pending_connector_notice.json"
        self.assertTrue(notice_path.is_file())

        # 2. User skips all connectors via installed script
        r_skip = subprocess.run(
            [
                sys.executable,
                str(tools_dir / "muse-connectors.py"),
                "skip",
                "--all",
                "--home", str(self.home),
                "--config", str(tools_dir / "connectors.json"),
            ],
            cwd=str(tools_dir),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r_skip.returncode, 0, r_skip.stdout + r_skip.stderr)
        self.assertFalse(notice_path.exists())

        # 3. Re-run setup (update): must NOT spam notification again
        r2 = subprocess.run(
            [
                sys.executable,
                str(SETUP_SCRIPT),
                "--home", str(self.home),
                "--repo", str(REPO),
                "--yes",
                "--skills-only",
                "--no-gitleaks",
                "--no-visual-check",
            ],
            cwd=str(REPO),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r2.returncode, 0, r2.stdout + r2.stderr)
        self.assertNotIn("MUSE NOTIFICATION — OPTIONAL CONNECTORS", r2.stdout)
        self.assertIn("tidak ada notifikasi baru", r2.stdout)
        self.assertFalse(notice_path.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
