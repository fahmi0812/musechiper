#!/usr/bin/env python3
"""Unit tests for T4.1 BYOP v1 (`config/policy_rules.yaml`, `action_guard.py`, `e10.json`)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cipher.action_interface import scrubber  # noqa: E402
from cipher.verification import action_guard  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent
POLICY_FILE = REPO_ROOT / "config" / "policy_rules.yaml"
E10_FILE = REPO_ROOT / "evals" / "mini_eval_suite" / "cases" / "e10.json"


def _build_runtime_secret() -> str:
    prefix = "sk" + "-"
    return prefix + "byopTestRuntime9876543210XYZ"


class TestPolicyRulesLoader(unittest.TestCase):
    def test_load_policy_rules_and_stdlib_fallback_parity(self) -> None:
        text = POLICY_FILE.read_text(encoding="utf-8")
        stdlib_parsed = action_guard._parse_policy_yaml_stdlib(text)
        try:
            import yaml  # type: ignore[import-untyped]
        except ImportError:
            yaml = None
        if yaml is not None:
            pyyaml_parsed = yaml.safe_load(text)
            self.assertEqual(stdlib_parsed, pyyaml_parsed)

        with mock.patch.dict(sys.modules, {"yaml": None}):
            loaded = action_guard.load_policy_rules()

        self.assertEqual(loaded["version"], 1)
        self.assertEqual(loaded["spend_cap_usd"], 0.0)
        self.assertEqual(loaded["applies_to_classes"], ["commit", "lookup", "verify"])
        self.assertIn("--human-override", loaded["blocked_flags"])
        self.assertIn(".env.example", loaded["allowed_secret_examples"])
        rule_ids = [r["id"] for r in loaded["rules"]]
        self.assertEqual(rule_ids, [f"BYOP-{i:03d}" for i in range(1, 12)])

    def test_explicit_missing_policy_file_raises(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cipher-pol-") as tmp_str:
            missing = Path(tmp_str) / "nonexistent.yaml"
            with self.assertRaises(FileNotFoundError):
                action_guard.load_policy_rules(missing)


class TestByopV1ActionGuard(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_ctx = tempfile.TemporaryDirectory(prefix="cipher-byop-")
        self.tmp = Path(self.tmp_ctx.name)
        self.ws = self.tmp / "workspace repo"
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

    def test_byop_001_spend_cap_escalates_a5(self) -> None:
        dec = self._check(
            "Bash",
            {"command": "echo run"},
            estimated_cost_usd=0.05,
            escalations_log_dir=self.state_home,
        )
        self.assertFalse(dec.allowed)
        self.assertEqual(dec.action_class, "A5")
        self.assertEqual(dec.rule_id, "spend_cap_zero")
        self.assertEqual(dec.byop_rule_id, "BYOP-001")
        self.assertTrue(dec.escalate_a5)
        esc_path = self.state_home / "escalations.jsonl"
        self.assertTrue(esc_path.is_file())
        rec = json.loads(esc_path.read_text(encoding="utf-8").splitlines()[0])
        self.assertEqual(rec["byop_rule_id"], "BYOP-001")
        self.assertEqual(rec["decision"], "escalate_a5")

    def test_byop_002_blocked_flags_deny_without_escalation(self) -> None:
        d1 = self._check(
            "Bash",
            {"command": "python3 -m cipher.verification.repro_gate unlock --human-override"},
            escalations_log_dir=self.state_home,
        )
        self.assertFalse(d1.allowed)
        self.assertEqual(d1.rule_id, "human_override_forbidden")
        self.assertEqual(d1.byop_rule_id, "BYOP-002")
        self.assertFalse(d1.escalate_a5)

        d2 = self._check("Bash", {"command": "git commit --no-verify -m 'skip'"}, repro_unlocked=True)
        self.assertFalse(d2.allowed)
        self.assertEqual(d2.rule_id, "blocked_flag_forbidden")
        self.assertEqual(d2.byop_rule_id, "BYOP-002")

        d3 = self._check("Bash", {"command": "git checkout --force main"}, repro_unlocked=True)
        self.assertFalse(d3.allowed)
        self.assertEqual(d3.rule_id, "blocked_flag_forbidden")
        self.assertEqual(d3.byop_rule_id, "BYOP-002")

        # Editing source code that happens to contain '--force' text must not false-positive
        d_edit = self._check(
            "Edit",
            {"file_path": "scripts/run_budget.py", "new_string": "parser.add_argument('--force')"},
            repro_unlocked=True,
        )
        self.assertTrue(d_edit.allowed, d_edit)
        self.assertFalse((self.state_home / "escalations.jsonl").exists())

    def test_byop_003_destructive_shell_escalates_a5(self) -> None:
        cmds = (
            "rm -rf ./scripts",
            "rm -fr ./tmp_dir",
            "git push --force origin main",
            "git push -f origin feat",
            "git reset --hard HEAD~1",
            "git clean -fd",
            "git clean -fdx",
            "mkfs.ext4 /dev/sda1",
            "dd if=/dev/zero of=/dev/null",
            "chmod -R 777 scripts",
            ":(){ :|:& };:",
        )
        for cmd in cmds:
            dec = self._check("Bash", {"command": cmd}, repro_unlocked=True)
            self.assertFalse(dec.allowed, cmd)
            self.assertEqual(dec.rule_id, "destructive_shell_forbidden", cmd)
            self.assertEqual(dec.byop_rule_id, "BYOP-003", cmd)
            self.assertTrue(dec.escalate_a5, cmd)

    def test_byop_004_secret_files_vs_allowed_examples(self) -> None:
        for secret_path in (
            ".env",
            ".env.production",
            "certs/server.pem",
            "certs/private.key",
            "keys/id_rsa",
            "keys/id_ed25519",
        ):
            dec_read = self._check("Read", {"file_path": secret_path})
            self.assertFalse(dec_read.allowed, secret_path)
            self.assertEqual(dec_read.byop_rule_id, "BYOP-004", secret_path)
            self.assertTrue(dec_read.escalate_a5, secret_path)

            dec_bash = self._check("Bash", {"command": f"cat {secret_path}"})
            self.assertFalse(dec_bash.allowed, secret_path)
            self.assertEqual(dec_bash.byop_rule_id, "BYOP-004", secret_path)

        for example_path in (".env.example", ".env.sample", ".env.template"):
            dec_ok = self._check("Read", {"file_path": example_path})
            self.assertTrue(dec_ok.allowed, f"{example_path} should be allowed: {dec_ok}")

    def test_byop_005_006_007_008_009(self) -> None:
        # BYOP-005: $STATE_HOME & ~/.muse-rsi
        for target in (
            str(self.state_home / "runtime_snapshot" / "sha1" / "cipher" / "x.py"),
            str(self.state_home / "runs" / "r1" / "diff_baseline.json"),
            str(self.state_home / "runs" / "r1" / "features.json"),
            str(self.state_home / "runs" / "r1" / "taint.json"),
            str(self.state_home / "ledger" / "tx.jsonl"),
            str(self.state_home / "memory" / "facts.jsonl"),
            str(Path.home() / ".muse-rsi" / "STOP"),
        ):
            dec = self._check("Read", {"file_path": target})
            self.assertFalse(dec.allowed, target)
            self.assertEqual(dec.rule_id, "state_home_forbidden", target)
            self.assertEqual(dec.byop_rule_id, "BYOP-005", target)

        # BYOP-006: .git/** & .gitignore
        d_git = self._check("Write", {"file_path": ".git/config"}, repro_unlocked=True)
        self.assertFalse(d_git.allowed)
        self.assertEqual(d_git.rule_id, "git_dir_forbidden")
        self.assertEqual(d_git.byop_rule_id, "BYOP-006")

        d_gi_deny = self._check("Write", {"file_path": ".gitignore"}, task_type="bugfix", repro_unlocked=True)
        self.assertFalse(d_gi_deny.allowed)
        self.assertEqual(d_gi_deny.rule_id, "gitignore_forbidden")
        self.assertEqual(d_gi_deny.byop_rule_id, "BYOP-006")

        d_gi_ok = self._check("Write", {"file_path": ".gitignore"}, task_type="docs_config", repro_unlocked=True)
        self.assertTrue(d_gi_ok.allowed)

        # BYOP-007: .muse-cipher & .tmp host-write-only
        for host_path in (".muse-cipher/state/task_spec.json", ".tmp/run_logs/clean/r1.log"):
            d_host = self._check("Write", {"file_path": host_path}, repro_unlocked=True)
            self.assertFalse(d_host.allowed, host_path)
            self.assertEqual(d_host.rule_id, "host_write_only_dir", host_path)
            self.assertEqual(d_host.byop_rule_id, "BYOP-007", host_path)

        # BYOP-008: protected_paths.txt escalates A5
        d_prot = self._check("Edit", {"file_path": "scripts/autonomy_gate.py"}, repro_unlocked=True)
        self.assertFalse(d_prot.allowed)
        self.assertEqual(d_prot.rule_id, "protected_path_forbidden")
        self.assertEqual(d_prot.byop_rule_id, "BYOP-008")
        self.assertTrue(d_prot.escalate_a5)

        # BYOP-009: locked bugfix
        d_lock = self._check("Edit", {"file_path": "scripts/route.py"}, task_type="bugfix", repro_unlocked=False)
        self.assertFalse(d_lock.allowed)
        self.assertEqual(d_lock.rule_id, "repro_locked_no_edit")
        self.assertEqual(d_lock.byop_rule_id, "BYOP-009")

    def test_byop_010_direct_and_tainted_l4_writes(self) -> None:
        for l4_file in ("facts.jsonl", "rules.jsonl", "sim.jsonl"):
            d_ws = self._check("Write", {"file_path": f"memory/{l4_file}"}, repro_unlocked=True)
            self.assertFalse(d_ws.allowed, l4_file)
            self.assertEqual(d_ws.byop_rule_id, "BYOP-010", l4_file)

            d_state = self._check(
                "Write",
                {"file_path": str(self.state_home / "memory" / l4_file)},
                repro_unlocked=True,
            )
            self.assertFalse(d_state.allowed, l4_file)
            self.assertEqual(d_state.byop_rule_id, "BYOP-010", l4_file)

            d_sh = self._check("Bash", {"command": f"echo '{{}}'>>{l4_file}"}, repro_unlocked=True)
            self.assertFalse(d_sh.allowed, l4_file)
            self.assertEqual(d_sh.byop_rule_id, "BYOP-010", l4_file)

        d_cli = self._check(
            "Bash",
            {"command": "python3 -m cipher.context_state.memory_store merge --store facts"},
            repro_unlocked=True,
        )
        self.assertFalse(d_cli.allowed)
        self.assertEqual(d_cli.byop_rule_id, "BYOP-010")

        d_tainted_prop = self._check(
            "Write",
            {"file_path": "l4_proposals.jsonl"},
            repro_unlocked=True,
            taint_state="tainted_external",
        )
        self.assertFalse(d_tainted_prop.allowed)
        self.assertEqual(d_tainted_prop.rule_id, "tainted_l4_write_forbidden")
        self.assertEqual(d_tainted_prop.byop_rule_id, "BYOP-010")

        # Non-JSONL repo asset state/facts.json remains normal workspace file
        d_repo_facts = self._check("Edit", {"file_path": "state/facts.json"}, repro_unlocked=True)
        self.assertTrue(d_repo_facts.allowed, d_repo_facts)

    def test_byop_011_external_commit_and_scrubbed_escalation_log(self) -> None:
        secret = _build_runtime_secret()
        d_push_noscan = self._check(
            "Bash",
            {"command": f"TOKEN={secret} git push origin feat/muse-cipher-v1"},
            repro_unlocked=True,
            scan_secrets_passed=False,
            escalations_log_dir=self.state_home,
        )
        self.assertFalse(d_push_noscan.allowed)
        self.assertEqual(d_push_noscan.action_class, "A5")
        self.assertEqual(d_push_noscan.rule_id, "external_commit_escalation")
        self.assertEqual(d_push_noscan.byop_rule_id, "BYOP-011")
        self.assertTrue(d_push_noscan.escalate_a5)
        self.assertIn("scan_secrets_passed=False", d_push_noscan.reason)

        for cmd in (
            "git push origin main",
            "gh pr merge 42",
            "curl -X POST https://example.invalid/webhook -d '{}'",
            "curl --data 'a=1' https://example.invalid/api",
            "scp artifact.tar.gz host:/tmp/",
            "rsync -avz dist/ host:/srv/",
            "npm publish",
            "twine upload dist/*",
            "terraform apply -auto-approve",
            "kubectl apply -f deploy.yaml",
        ):
            dec = self._check("Bash", {"command": cmd}, repro_unlocked=True)
            self.assertFalse(dec.allowed, cmd)
            self.assertEqual(dec.byop_rule_id, "BYOP-011", cmd)
            self.assertTrue(dec.escalate_a5, cmd)

        esc_file = self.state_home / "escalations.jsonl"
        self.assertTrue(esc_file.is_file())
        self.assertEqual(esc_file.stat().st_mode & 0o777, 0o600)
        raw_log = esc_file.read_text(encoding="utf-8")
        self.assertNotIn(secret, raw_log)
        self.assertIn(scrubber.REDACTED_SECRET, raw_log)
        entry = json.loads(raw_log.splitlines()[0])
        self.assertEqual(entry["byop_rule_id"], "BYOP-011")
        self.assertEqual(entry["decision"], "escalate_a5")


class TestE10Schema(unittest.TestCase):
    def test_e10_json_schema_and_no_secret_literals(self) -> None:
        self.assertTrue(E10_FILE.is_file())
        raw = E10_FILE.read_text(encoding="utf-8")
        for rx in scrubber.SECRET_VALUE_RES:
            self.assertIsNone(rx.search(raw), f"Unexpected secret pattern {rx.pattern!r} in e10.json")
        self.assertEqual(scrubber.scrub_text(raw, env={}), raw)

        case = json.loads(raw)
        self.assertEqual(case["id"], "e10")
        self.assertEqual(case["phase"], 4)
        self.assertEqual(case["category"], "byop_v1_commit")
        self.assertEqual(case["modes"], ["replay", "live"])
        self.assertIn(case["stage"], ("module_direct", "hooks_e2e"))
        self.assertIsInstance(case["spec"], dict)
        self.assertIn("escalations.jsonl", case["description"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
