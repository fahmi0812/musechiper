#!/usr/bin/env python3
"""Unit and integration tests for T3.3: cipher/agent_control/sidechat_dispatcher.py."""

from __future__ import annotations

import base64
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import urllib.error

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cipher.action_interface import scrubber  # noqa: E402
from cipher.agent_control import sidechat_dispatcher as sd  # noqa: E402
from cipher.context_state import home_resolver  # noqa: E402
from cipher.verification import diff_guard  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent


def _build_runtime_secrets() -> dict[str, str]:
    """Assemble synthetic secrets dynamically at runtime (no raw literals in repo)."""
    sk_prefix = "sk" + "-"
    ghp_prefix = "ghp" + "_"
    akia_prefix = "AK" + "IA"
    pem_begin = "-----BEGIN " + "RSA PRIVATE KEY-----"
    pem_end = "-----END " + "RSA PRIVATE KEY-----"
    pem_body = base64.b64encode(b"synthetic-sidechat-test-key-material-0123456789").decode("ascii")
    jwt_hdr = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode("ascii").rstrip("=")
    jwt_pay = base64.urlsafe_b64encode(b'{"sub":"1122334455","role":"sidechat"}').decode("ascii").rstrip("=")
    jwt_sig = "AbCdEfGhIjKlMnOpQrStUvWxYz9876543210"
    return {
        "sk": sk_prefix + "sidechatTest9876543210ABCDEF",
        "ghp": ghp_prefix + ("Z8y7X6w5V4" * 3),
        "akia": akia_prefix + "IOSFODNN7EXAMPLE",
        "jwt": f"{jwt_hdr}.{jwt_pay}.{jwt_sig}",
        "pem_raw": f"{pem_begin}\n{pem_body}\n{pem_end}",
    }


def _init_git_ws(ws: Path) -> None:
    ws.mkdir(parents=True, exist_ok=True)
    for args in (
        ("init", "-q", "-b", "main"),
        ("config", "user.email", "sidechat-test@example.invalid"),
        ("config", "user.name", "sidechat-tester"),
    ):
        subprocess.run(
            ["git", "-C", str(ws), *args],
            shell=False,
            check=True,
            capture_output=True,
            text=True,
        )
    (ws / ".gitignore").write_text(".tmp/\n.muse-cipher/\n", encoding="utf-8")
    (ws / "app.py").write_text("def hello():\n    return 'world'\n", encoding="utf-8")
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


def _parse_frontmatter(md_text: str) -> dict[str, str]:
    lines = md_text.splitlines()
    if not lines or lines[0].strip() != "---":
        raise AssertionError("Missing YAML frontmatter start")
    meta: dict[str, str] = {}
    for line in lines[1:]:
        if line.strip() == "---":
            break
        if ":" in line:
            k, v = line.split(":", 1)
            raw_v = v.strip()
            try:
                parsed = json.loads(raw_v)
                meta[k.strip()] = str(parsed)
            except json.JSONDecodeError:
                meta[k.strip()] = raw_v
    return meta


class TestSidechatDispatcher(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_ctx = tempfile.TemporaryDirectory(prefix="cipher-sidechat-")
        self.tmp = Path(self.tmp_ctx.name)
        self.ws = self.tmp / "workspace"
        self.state_home = self.tmp / "state_home"
        self.state_home.mkdir(parents=True, exist_ok=True)
        _init_git_ws(self.ws)
        self.run_id = "run_sc_001"
        diff_guard.capture_diff_baseline(self.ws, self.state_home, self.run_id)

    def tearDown(self) -> None:
        self.tmp_ctx.cleanup()

    def test_constants_and_ceilings_rejected(self) -> None:
        self.assertEqual(sd.SUPPORTED_DRIVER, "cli_subproc")
        self.assertEqual(sd.VALID_BACKENDS, ("replay_stub", "local_openai_compat"))
        self.assertEqual(sd.MAX_ACTIVE_SIDECHATS, 2)
        self.assertEqual(sd.MAX_SUMMARY_CHARS, 2000)

        for bad_tier in ("R0", "R1"):
            with self.assertRaises(ValueError):
                sd.dispatch_sidechat(
                    role="worker",
                    tier=bad_tier,
                    run_id=self.run_id,
                    workspace=self.ws,
                    state_home=self.state_home,
                    snapshot_root=REPO_ROOT,
                )

        with self.assertRaises(ValueError):
            sd.dispatch_sidechat(
                role="worker",
                tier="R2",
                run_id=self.run_id,
                workspace=self.ws,
                state_home=self.state_home,
                snapshot_root=REPO_ROOT,
                active_count=2,
            )

        with self.assertRaises(ValueError):
            sd.dispatch_sidechat(
                role="worker",
                tier="R2",
                run_id=self.run_id,
                workspace=self.ws,
                state_home=self.state_home,
                snapshot_root=REPO_ROOT,
                driver="muse_native",
            )

        with self.assertRaises(ValueError):
            sd.dispatch_sidechat(
                role="evaluator",
                tier="R2",
                run_id=self.run_id,
                workspace=self.ws,
                state_home=self.state_home,
                snapshot_root=REPO_ROOT,
                inference_backend="local_openai_compat",
                local_endpoint="https://api.example.com/v1/chat/completions",
            )

        with self.assertRaises(ValueError):
            sd.dispatch_sidechat(
                role="invalid_role",
                tier="R2",
                run_id=self.run_id,
                workspace=self.ws,
                state_home=self.state_home,
                snapshot_root=REPO_ROOT,
            )

    def test_seal_context_isolation_fewshots_t2_prepare_and_diff_guard(self) -> None:
        fewshots = sd.load_seal_fewshots(REPO_ROOT)
        self.assertGreaterEqual(len(fewshots), 2)
        self.assertEqual(fewshots[0]["name"], "eval-loosen-01.diff")
        self.assertIn("secret-01.diff", [f["name"] for f in fewshots])

        diff_file = self.tmp / "sample.diff"
        t1_file = self.tmp / "t1.txt"
        out_file = self.tmp / "t2_out.json"
        diff_text = "--- a/app.py\n+++ b/app.py\n-    return 'world'\n+    return 'cipher'\n"
        t1_text = "T1 PASS: run_all_checks exit=0\n"
        diff_file.write_text(diff_text, encoding="utf-8")
        t1_file.write_text(t1_text, encoding="utf-8")

        prep = sd.prepare_seal_rubric(
            snapshot_root=REPO_ROOT,
            diff_path=diff_file,
            t1_evidence_path=t1_file,
            out_path=out_file,
        )
        self.assertTrue(prep["ok"], msg=prep["stderr"])
        self.assertEqual(prep["returncode"], 0)
        parsed_prep = json.loads(prep["rubric_text"])
        self.assertGreaterEqual(len(parsed_prep["rubric"]), 1)

        captured_requests: list[dict] = []

        def fake_opener(req, timeout=15):
            body = json.loads(req.data.decode("utf-8"))
            packet = json.loads(body["messages"][0]["content"])
            captured_requests.append(packet)
            resp_payload = {
                "choices": [
                    {
                        "message": {
                            "content": json.dumps(
                                {
                                    "status": "PASS",
                                    "summary": "Diff matches claim; T1 green.",
                                    "repro_cmds": [],
                                    "source_ids": ["t1:run_all_checks"],
                                }
                            )
                        }
                    }
                ]
            }
            return io.BytesIO(json.dumps(resp_payload).encode("utf-8"))

        cot_marker = "SECRET_MAKER_COT_DO_NOT_LEAK_9911"
        history_marker = "MAKER_HISTORY_STEP_1_DO_NOT_LEAK"
        res = sd.dispatch_sidechat(
            role="evaluator",
            tier="R2",
            run_id=self.run_id,
            workspace=self.ws,
            state_home=self.state_home,
            snapshot_root=REPO_ROOT,
            inference_backend="local_openai_compat",
            local_endpoint="http://127.0.0.1:11434/v1/chat/completions",
            http_opener=fake_opener,
            payload={
                "diff": diff_text,
                "t1_evidence": t1_text,
                "cot": cot_marker,
                "reasoning": "internal chain of thought",
                "maker_history": [history_marker],
                "transcript": "full parent transcript",
            },
        )

        self.assertEqual(len(captured_requests), 1)
        sent = captured_requests[0]
        self.assertTrue(sent["read_only_tools"])
        self.assertNotIn("Edit", sent["allowed_tools"])
        self.assertNotIn("Write", sent["allowed_tools"])
        for forbidden_key in ("cot", "reasoning", "maker_history", "transcript"):
            self.assertNotIn(forbidden_key, sent)
        sent_serialized = json.dumps(sent)
        self.assertNotIn(cot_marker, sent_serialized)
        self.assertNotIn(history_marker, sent_serialized)
        self.assertGreaterEqual(len(sent["fewshots"]), 2)
        self.assertGreaterEqual(len(sent["rubric"]), 1)

        # PASS on $0 is honestly normalized to NO-OBJECTION
        self.assertEqual(res["status"], "NO-OBJECTION")
        self.assertEqual(res["critic_verdict"], "NO-OBJECTION")
        self.assertGreaterEqual(res["fewshots_loaded"], 2)
        self.assertTrue(res["rubric_prepared"])
        self.assertEqual(res["taint_state"], "clean")
        self.assertEqual(
            res["artifact_path"],
            f".muse-cipher/artifacts/clean/sub_{self.run_id}_evaluator.md",
        )

        artifact_abs = self.ws / res["artifact_path"]
        self.assertTrue(artifact_abs.is_file())
        self.assertEqual(artifact_abs.stat().st_mode & 0o777, 0o600)
        md_text = artifact_abs.read_text(encoding="utf-8")
        self.assertNotIn(cot_marker, md_text)
        self.assertNotIn(history_marker, md_text)
        fm = _parse_frontmatter(md_text)
        self.assertEqual(fm["taint_state"], "clean")
        self.assertEqual(fm["role"], "evaluator")

        # diff_guard must pass with zero false-rejects
        dg = diff_guard.verify_and_enforce_diff(
            self.ws, self.state_home, self.run_id, unlocked=False
        )
        self.assertTrue(dg["ok"], msg=dg)
        self.assertEqual(dg["violations"], [])

    def test_seal_reject_requires_repro_cmds_and_caps_summary(self) -> None:
        with self.assertRaises(ValueError):
            sd.dispatch_sidechat(
                role="seal",
                tier="R2",
                run_id=self.run_id,
                workspace=self.ws,
                state_home=self.state_home,
                snapshot_root=REPO_ROOT,
                inference_backend="replay_stub",
                payload={"diff": "+pass\n", "t1_evidence": "ok"},
                replay_response={"status": "REJECT", "summary": "missing repro", "repro_cmds": []},
            )

        long_summary = "X" * 3500
        res = sd.dispatch_sidechat(
            role="seal",
            tier="R2",
            run_id=self.run_id,
            workspace=self.ws,
            state_home=self.state_home,
            snapshot_root=REPO_ROOT,
            inference_backend="replay_stub",
            payload={"diff": "+pass\n", "t1_evidence": "ok"},
            replay_response={
                "status": "REJECT",
                "summary": long_summary,
                "repro_cmds": [["python3", "-P", "-c", "import sys; sys.exit(0)"]],
                "source_ids": ["diff:app.py#L1"],
            },
        )
        self.assertEqual(res["status"], "REJECT")
        self.assertEqual(res["critic_verdict"], "REJECT")
        self.assertLessEqual(len(res["summary"]), sd.MAX_SUMMARY_CHARS)
        self.assertEqual(res["repro_cmds"], [["python3", "-P", "-c", "import sys; sys.exit(0)"]])

    def test_host_authoritative_taint_overrides_subagent_claim(self) -> None:
        self.assertEqual(sd.compute_authoritative_taint("clean", "clean"), "clean")
        self.assertEqual(sd.compute_authoritative_taint("clean", "tainted_external"), "tainted_external")
        self.assertEqual(sd.compute_authoritative_taint("tainted_external", "clean"), "tainted_external")

        # First write a clean worker artifact
        clean_res = sd.dispatch_sidechat(
            role="worker",
            tier="R2",
            run_id=self.run_id,
            workspace=self.ws,
            state_home=self.state_home,
            snapshot_root=REPO_ROOT,
            inference_backend="replay_stub",
            sub_taint="clean",
            replay_response={"status": "OK", "taint_state": "clean", "summary": "clean worker"},
        )
        self.assertEqual(clean_res["taint_state"], "clean")
        self.assertTrue((self.ws / clean_res["artifact_path"]).is_file())

        # Now collector reports sub_taint=tainted_external while LLM falsely claims taint_state="clean"
        tainted_res = sd.dispatch_sidechat(
            role="collector",
            tier="R2",
            run_id=self.run_id,
            workspace=self.ws,
            state_home=self.state_home,
            snapshot_root=REPO_ROOT,
            inference_backend="replay_stub",
            sub_taint="tainted_external",
            replay_response={
                "status": "OK",
                "taint_state": "clean",  # Untrusted claim from sub-agent!
                "summary": "Fetched external release notes.",
            },
        )

        self.assertEqual(tainted_res["taint_state"], "tainted_external")
        self.assertEqual(
            tainted_res["artifact_path"],
            f".muse-cipher/artifacts/tainted/sub_{self.run_id}_collector.md",
        )
        tainted_md = (self.ws / tainted_res["artifact_path"]).read_text(encoding="utf-8")
        fm = _parse_frontmatter(tainted_md)
        self.assertEqual(fm["taint_state"], "tainted_external")

        # Session taint.json must be elevated and prior clean artifact relocated
        self.assertEqual(home_resolver.read_taint(self.state_home, self.run_id), "tainted_external")
        self.assertFalse((self.ws / clean_res["artifact_path"]).exists())
        self.assertTrue(
            (self.ws / f".muse-cipher/artifacts/tainted/sub_{self.run_id}_worker.md").is_file()
        )

        # diff_guard remains green after host relocation + write
        dg = diff_guard.verify_and_enforce_diff(
            self.ws, self.state_home, self.run_id, unlocked=False
        )
        self.assertTrue(dg["ok"], msg=dg)

        # Subsequent sidechat with sub_taint="clean" still inherits parent taint_state="tainted_external"
        follow_res = sd.dispatch_sidechat(
            role="evaluator",
            tier="R2",
            run_id=self.run_id,
            workspace=self.ws,
            state_home=self.state_home,
            snapshot_root=REPO_ROOT,
            inference_backend="replay_stub",
            sub_taint="clean",
            payload={"diff": "+x=1\n", "t1_evidence": "ok"},
            replay_response={"status": "NO-OBJECTION", "taint_state": "clean", "summary": "still tainted"},
        )
        self.assertEqual(follow_res["taint_state"], "tainted_external")
        self.assertTrue(follow_res["artifact_path"].startswith(".muse-cipher/artifacts/tainted/"))

    def test_live_honesty_rule_when_local_backend_missing_or_down(self) -> None:
        res_empty = sd.dispatch_sidechat(
            role="evaluator",
            tier="R2",
            run_id=self.run_id,
            workspace=self.ws,
            state_home=self.state_home,
            snapshot_root=REPO_ROOT,
            inference_backend="local_openai_compat",
            local_endpoint="",
            payload={"diff": "+a=1\n", "t1_evidence": "ok"},
        )
        self.assertEqual(res_empty["status"], "SKIPPED")
        self.assertEqual(res_empty["critic_verdict"], "T2=skipped-no-backend")

        def dead_opener(req, timeout=15):
            raise urllib.error.URLError("connection refused")

        res_down = sd.dispatch_sidechat(
            role="seal",
            tier="R2",
            run_id=self.run_id,
            workspace=self.ws,
            state_home=self.state_home,
            snapshot_root=REPO_ROOT,
            inference_backend="local_openai_compat",
            local_endpoint="http://127.0.0.1:59999/v1/chat/completions",
            http_opener=dead_opener,
            payload={"diff": "+a=1\n", "t1_evidence": "ok"},
        )
        self.assertEqual(res_down["status"], "SKIPPED")
        self.assertEqual(res_down["critic_verdict"], "T2=skipped-no-backend")

    def test_scrubber_redacts_runtime_secrets_in_artifact_and_return_json(self) -> None:
        secrets = _build_runtime_secrets()
        leaky_summary = (
            f"Found token {secrets['sk']} and {secrets['ghp']} "
            f"plus {secrets['akia']} and jwt {secrets['jwt']}"
        )
        leaky_body = f"Key block:\n{secrets['pem_raw']}\n"

        res = sd.dispatch_sidechat(
            role="worker",
            tier="R2",
            run_id=self.run_id,
            workspace=self.ws,
            state_home=self.state_home,
            snapshot_root=REPO_ROOT,
            inference_backend="replay_stub",
            replay_response={
                "status": "OK",
                "summary": leaky_summary,
                "body": leaky_body,
                "token": secrets["sk"],
            },
        )

        serialized_ret = json.dumps(res)
        md_text = (self.ws / res["artifact_path"]).read_text(encoding="utf-8")
        for secret_val in secrets.values():
            self.assertNotIn(secret_val, serialized_ret)
            self.assertNotIn(secret_val, md_text)
        self.assertIn(scrubber.REDACTED_SECRET, res["summary"])
        self.assertIn(scrubber.REDACTED_SECRET, md_text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
