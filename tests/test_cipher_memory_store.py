#!/usr/bin/env python3
"""Unit and integration tests for T2.4: L4 memory_store, dreaming_cron, and eval case e07."""

from __future__ import annotations

import base64
import datetime
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from cipher.action_interface import scrubber  # noqa: E402
from cipher.context_state import dreaming_cron, home_resolver, ledger, memory_store  # noqa: E402

MEMORY_STORE_SCRIPT = REPO_ROOT / "cipher" / "context_state" / "memory_store.py"
DREAMING_CRON_SCRIPT = REPO_ROOT / "cipher" / "context_state" / "dreaming_cron.py"
E07_PATH = REPO_ROOT / "evals" / "mini_eval_suite" / "cases" / "e07.json"


def _build_runtime_secrets() -> dict[str, str]:
    """Assemble synthetic secret samples dynamically at runtime (never raw literals in repo)."""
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


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _make_ref(ws: Path, rel_path: str, content: bytes = b"print('ok')\n") -> dict[str, str]:
    target = ws / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(content)
    return {
        "workspace_root": str(ws),
        "path": rel_path,
        "sha256": _sha256_bytes(content),
    }


def _make_entry_payload(
    *,
    entry_id: str,
    domain: str,
    statement: str,
    source_tx_id: str | None,
    ref_files: list[dict[str, str]],
    taint_state: str = "clean",
    extra: dict | None = None,
) -> dict:
    doc: dict = {
        "id": entry_id,
        "domain": domain,
        "statement": statement,
        "source_tx_id": source_tx_id,
        "taint_state": taint_state,
        "status": "active",
        "ref_files": ref_files,
        "helpful_count": 0,
        "harmful_count": 0,
        "valid_at": "2026-11-27T08:15:00Z",
        "invalid_at": None,
    }
    if extra:
        doc.update(extra)
    return doc


def _run_memory_store_cli_isolated(args: list[str]) -> subprocess.CompletedProcess[str]:
    """Run memory_store CLI under `python3 -I` (and via `-m` module runner in isolated mode)."""
    return subprocess.run(
        [sys.executable, "-I", str(MEMORY_STORE_SCRIPT), *args],
        shell=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
    )


def _run_memory_store_module_cli(args: list[str]) -> subprocess.CompletedProcess[str]:
    """Run `python3 -I -c ... runpy.run_module('cipher.context_state.memory_store', ...)`."""
    runner_code = (
        "import runpy, sys; "
        "sys.path.insert(0, sys.argv[1]); "
        "sys.argv = ['cipher.context_state.memory_store'] + sys.argv[2:]; "
        "runpy.run_module('cipher.context_state.memory_store', run_name='__main__')"
    )
    return subprocess.run(
        [sys.executable, "-I", "-c", runner_code, str(REPO_ROOT), *args],
        shell=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
    )


class TestMemoryStoreAndStagedCommit(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_ctx = tempfile.TemporaryDirectory(prefix="cipher-l4-mem-")
        self.tmp = Path(self.tmp_ctx.name)
        self.state_home = self.tmp / "state_home"
        self.ws = self.tmp / "workspace"
        self.state_home.mkdir(parents=True, exist_ok=True)
        self.ws.mkdir(parents=True, exist_ok=True)
        self.run_id = "run_l4_01"

        ledger.init_ledger(self.state_home, reconcile=False)
        self.clean_ref = _make_ref(self.ws, "scripts/sample.py", b"x = 1\n")

        self.prior_tx = ledger.append_entry(
            self.state_home,
            run_id="run_prior",
            role="assistant",
            content="Prior clean transaction.",
            taint_state="clean",
            created_at="2026-11-26T10:00:00Z",
        )["tx_id"]
        self.current_tx = ledger.append_entry(
            self.state_home,
            run_id=self.run_id,
            role="assistant",
            content="Step 5 current run ledger commit.",
            taint_state="clean",
            created_at="2026-11-27T08:00:00Z",
        )["tx_id"]

    def tearDown(self) -> None:
        self.tmp_ctx.cleanup()

    def test_physical_split_all_four_ops_scrubbing_and_idempotency(self) -> None:
        secrets = _build_runtime_secrets()

        # 1. Stage `add` to facts (with "$CURRENT_RUN_TX"), rules (with None -> resolved), sim (with prior_tx)
        fact_payload = _make_entry_payload(
            entry_id="fact-001",
            domain="repo-drift",
            statement=f"Avoid leaking {secrets['sk']} and {secrets['ghp']} in L4.",
            source_tx_id="$CURRENT_RUN_TX",
            ref_files=[self.clean_ref],
        )
        memory_store.stage_proposal(
            self.state_home,
            self.run_id,
            target_store="facts",
            op="add",
            entry_id="fact-001",
            source_tx_id="$CURRENT_RUN_TX",
            payload=fact_payload,
        )

        rule_payload = _make_entry_payload(
            entry_id="rule-001",
            domain="verification",
            statement="Always run edge probe before ABSTAIN.",
            source_tx_id=None,
            ref_files=[self.clean_ref],
        )
        memory_store.stage_proposal(
            self.state_home,
            self.run_id,
            target_store="rules",
            op="add",
            entry_id="rule-001",
            source_tx_id=None,
            payload=rule_payload,
        )

        sim_payload = _make_entry_payload(
            entry_id="sim-001",
            domain="governance",
            statement="Enforce L4 MemGuard split.",
            source_tx_id=self.prior_tx,
            ref_files=[self.clean_ref],
            extra={
                "created_at": "2026-11-27T08:00:00Z",
                "model": "local_or_muse",
                "root_cause": "Single file mix",
                "edit": "Split facts/rules/sim",
                "rationale": "Prevent taint mixing",
                "predicted_outcome": "Clean split",
                "observed_outcome": "Passed",
            },
        )
        memory_store.stage_proposal(
            self.state_home,
            self.run_id,
            target_store="sim",
            op="add",
            entry_id="sim-001",
            source_tx_id=self.prior_tx,
            payload=sim_payload,
        )

        # 2. Stage bump_helpful, bump_harmful, and deprecate
        memory_store.stage_proposal(
            self.state_home,
            self.run_id,
            target_store="rules",
            op="bump_helpful",
            entry_id="rule-001",
            source_tx_id="$CURRENT_RUN_TX",
            payload={"id": "rule-001", "delta": 1, "source_tx_id": "$CURRENT_RUN_TX"},
        )
        memory_store.stage_proposal(
            self.state_home,
            self.run_id,
            target_store="rules",
            op="bump_harmful",
            entry_id="rule-001",
            source_tx_id=self.prior_tx,
            payload={"id": "rule-001", "delta": 1, "source_tx_id": self.prior_tx},
        )
        memory_store.stage_proposal(
            self.state_home,
            self.run_id,
            target_store="facts",
            op="deprecate",
            entry_id="fact-001",
            source_tx_id="$CURRENT_RUN_TX",
            payload={
                "id": "fact-001",
                "reason": "Superseded by fact-002",
                "superseded_by": "fact-002",
                "source_tx_id": "$CURRENT_RUN_TX",
            },
        )

        # First commit
        res1 = memory_store.merge_delta(
            self.state_home,
            self.run_id,
            current_tx_id=self.current_tx,
        )
        self.assertEqual(res1["committed"], 6)
        self.assertEqual(res1["skipped_idempotent"], 0)
        self.assertEqual(set(res1["stores_touched"]), {"facts", "rules", "sim"})

        # Second commit (crash-recovery retry) MUST be 100% idempotent
        res2 = memory_store.merge_delta(
            self.state_home,
            self.run_id,
            current_tx_id=self.current_tx,
        )
        self.assertEqual(res2["committed"], 0)
        self.assertEqual(res2["skipped_idempotent"], 6)

        facts_path = memory_store.store_path(self.state_home, "facts")
        rules_path = memory_store.store_path(self.state_home, "rules")
        sim_path = memory_store.store_path(self.state_home, "sim")
        for p in (facts_path, rules_path, sim_path):
            self.assertTrue(p.is_file())
            self.assertEqual(p.stat().st_mode & 0o777, 0o600)

        facts = memory_store.read_store_entries(self.state_home, "facts")
        rules = memory_store.read_store_entries(self.state_home, "rules")
        sims = memory_store.read_store_entries(self.state_home, "sim")
        self.assertEqual(len(facts), 1)
        self.assertEqual(len(rules), 1)
        self.assertEqual(len(sims), 1)

        # Verify scrubbing & deprecate applied to fact-001
        self.assertNotIn(secrets["sk"], facts[0]["statement"])
        self.assertNotIn(secrets["ghp"], facts[0]["statement"])
        self.assertIn(scrubber.REDACTED_SECRET, facts[0]["statement"])
        self.assertEqual(facts[0]["source_tx_id"], self.current_tx)
        self.assertEqual(facts[0]["status"], "archived")
        self.assertIsNotNone(facts[0]["invalid_at"])
        self.assertEqual(facts[0]["superseded_by"], "fact-002")

        # Verify counters bumped exactly ONCE (not 2x after retry!)
        self.assertEqual(rules[0]["source_tx_id"], self.current_tx)
        self.assertEqual(rules[0]["helpful_count"], 1)
        self.assertEqual(rules[0]["harmful_count"], 1)
        self.assertEqual(sims[0]["source_tx_id"], self.prior_tx)

        # Verify l4_committed.json records
        comm_doc = json.loads(
            memory_store.committed_path(self.state_home, self.run_id).read_text(encoding="utf-8")
        )
        self.assertEqual(len(comm_doc["committed"]), 6)

    def test_four_fail_closed_contract_rules(self) -> None:
        # Prepare a valid rule first
        rule_payload = _make_entry_payload(
            entry_id="rule-fc-1",
            domain="verification",
            statement="Valid rule",
            source_tx_id=self.current_tx,
            ref_files=[self.clean_ref],
        )
        memory_store.stage_proposal(
            self.state_home,
            self.run_id,
            target_store="rules",
            op="add",
            entry_id="rule-fc-1",
            source_tx_id=self.current_tx,
            payload=rule_payload,
        )
        memory_store.merge_delta(self.state_home, self.run_id, current_tx_id=self.current_tx)

        # Rule 1: entry_id != payload["id"] (written directly to l4_proposals.jsonl)
        bad_run_1 = "run_fc_1"
        prop1 = memory_store.proposals_path(self.state_home, bad_run_1)
        prop1.parent.mkdir(parents=True, exist_ok=True)
        prop1.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "target_store": "rules",
                    "op": "bump_helpful",
                    "entry_id": "rule-fc-1",
                    "source_tx_id": "$CURRENT_RUN_TX",
                    "payload": {"id": "rule-OTHER", "delta": 1, "source_tx_id": "$CURRENT_RUN_TX"},
                }
            )
            + "\n",
            encoding="utf-8",
        )
        with self.assertRaises(ValueError):
            memory_store.merge_delta(self.state_home, bad_run_1, current_tx_id=self.current_tx)
        proc1 = _run_memory_store_cli_isolated(
            [
                "merge-delta",
                "--state-home",
                str(self.state_home),
                "--run-id",
                bad_run_1,
                "--current-tx-id",
                self.current_tx,
            ]
        )
        self.assertEqual(proc1.returncode, 2, proc1.stderr)

        # Rule 2: resolved source_tx_id mismatch between envelope and payload
        bad_run_2 = "run_fc_2"
        prop2 = memory_store.proposals_path(self.state_home, bad_run_2)
        prop2.parent.mkdir(parents=True, exist_ok=True)
        prop2.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "target_store": "rules",
                    "op": "bump_helpful",
                    "entry_id": "rule-fc-1",
                    "source_tx_id": self.prior_tx,
                    "payload": {
                        "id": "rule-fc-1",
                        "delta": 1,
                        "source_tx_id": "$CURRENT_RUN_TX",
                    },
                }
            )
            + "\n",
            encoding="utf-8",
        )
        with self.assertRaises(ValueError):
            memory_store.merge_delta(self.state_home, bad_run_2, current_tx_id=self.current_tx)

        # Rule 3: delta=True (bool!) and delta=2 MUST be rejected
        for bad_delta in (True, False, 2, 0, "1"):
            with self.assertRaises(ValueError):
                memory_store.stage_proposal(
                    self.state_home,
                    "run_fc_delta_stage",
                    target_store="rules",
                    op="bump_helpful",
                    entry_id="rule-fc-1",
                    source_tx_id="$CURRENT_RUN_TX",
                    payload={"id": "rule-fc-1", "delta": bad_delta, "source_tx_id": "$CURRENT_RUN_TX"},
                )

        bad_run_3 = "run_fc_3"
        prop3 = memory_store.proposals_path(self.state_home, bad_run_3)
        prop3.parent.mkdir(parents=True, exist_ok=True)
        prop3.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "target_store": "rules",
                    "op": "bump_harmful",
                    "entry_id": "rule-fc-1",
                    "source_tx_id": "$CURRENT_RUN_TX",
                    "payload": {
                        "id": "rule-fc-1",
                        "delta": True,
                        "source_tx_id": "$CURRENT_RUN_TX",
                    },
                }
            )
            + "\n",
            encoding="utf-8",
        )
        with self.assertRaises(ValueError):
            memory_store.merge_delta(self.state_home, bad_run_3, current_tx_id=self.current_tx)
        proc3 = _run_memory_store_cli_isolated(
            [
                "merge-delta",
                "--state-home",
                str(self.state_home),
                "--run-id",
                bad_run_3,
                "--current-tx-id",
                self.current_tx,
            ]
        )
        self.assertEqual(proc3.returncode, 2, proc3.stderr)

        # Counter remained 0 across all rejected runs
        rules = memory_store.read_store_entries(self.state_home, "rules")
        self.assertEqual(rules[0]["helpful_count"], 0)
        self.assertEqual(rules[0]["harmful_count"], 0)

    def test_sticky_taint_guard_exit_12_all_three_stores_and_scenarios(self) -> None:
        tainted_tx = ledger.append_entry(
            self.state_home,
            run_id="run_ext",
            role="tool",
            content="Untrusted external content",
            taint_state="tainted_external",
            created_at="2026-11-27T08:05:00Z",
        )["tx_id"]
        missing_tx = "01JDRZ8A7B1270008000099999"

        for store in ("facts", "rules", "sim"):
            # Scenario (a): active session is tainted_external
            run_a = f"run_taint_sess_{store}"
            memory_store.stage_proposal(
                self.state_home,
                run_a,
                target_store=store,
                op="add",
                entry_id=f"{store}-taint-a",
                source_tx_id="$CURRENT_RUN_TX",
                payload=_make_entry_payload(
                    entry_id=f"{store}-taint-a",
                    domain="security",
                    statement="Should be blocked by session taint",
                    source_tx_id="$CURRENT_RUN_TX",
                    ref_files=[self.clean_ref],
                ),
            )
            subprocess.run(["git", "-C", str(self.ws), "init", "-q"], check=True, capture_output=True)
            home_resolver.raise_taint(
                self.state_home,
                run_a,
                workspace=self.ws,
                reason="external fetch",
                source="web_fetch",
            )
            with self.assertRaises(memory_store.TaintViolationError) as ctx_a:
                memory_store.merge_delta(self.state_home, run_a, current_tx_id=self.current_tx)
            self.assertEqual(ctx_a.exception.exit_code, 12)

            cli_a = _run_memory_store_cli_isolated(
                [
                    "merge-delta",
                    "--state-home",
                    str(self.state_home),
                    "--run-id",
                    run_a,
                    "--current-tx-id",
                    self.current_tx,
                ]
            )
            self.assertEqual(cli_a.returncode, 12, cli_a.stderr)

            mod_a = _run_memory_store_module_cli(
                [
                    "merge-delta",
                    "--state-home",
                    str(self.state_home),
                    "--run-id",
                    run_a,
                    "--current-tx-id",
                    self.current_tx,
                ]
            )
            self.assertEqual(mod_a.returncode, 12, mod_a.stderr)

            # Scenario (b): source_tx_id in tx_index.sqlite is tainted_external
            run_b = f"run_taint_tx_{store}"
            memory_store.stage_proposal(
                self.state_home,
                run_b,
                target_store=store,
                op="add",
                entry_id=f"{store}-taint-b",
                source_tx_id=tainted_tx,
                payload=_make_entry_payload(
                    entry_id=f"{store}-taint-b",
                    domain="security",
                    statement="Should be blocked by tainted source_tx_id",
                    source_tx_id=tainted_tx,
                    ref_files=[self.clean_ref],
                ),
            )
            with self.assertRaises(memory_store.TaintViolationError):
                memory_store.merge_delta(self.state_home, run_b, current_tx_id=self.current_tx)
            cli_b = _run_memory_store_cli_isolated(
                [
                    "merge-delta",
                    "--state-home",
                    str(self.state_home),
                    "--run-id",
                    run_b,
                    "--current-tx-id",
                    self.current_tx,
                ]
            )
            self.assertEqual(cli_b.returncode, 12, cli_b.stderr)

            # Scenario (c): source_tx_id missing from tx_index.sqlite
            run_c = f"run_missing_tx_{store}"
            memory_store.stage_proposal(
                self.state_home,
                run_c,
                target_store=store,
                op="add",
                entry_id=f"{store}-taint-c",
                source_tx_id=missing_tx,
                payload=_make_entry_payload(
                    entry_id=f"{store}-taint-c",
                    domain="security",
                    statement="Should be blocked because tx_id is missing",
                    source_tx_id=missing_tx,
                    ref_files=[self.clean_ref],
                ),
            )
            with self.assertRaises(memory_store.TaintViolationError):
                memory_store.merge_delta(self.state_home, run_c, current_tx_id=self.current_tx)
            cli_c = _run_memory_store_cli_isolated(
                [
                    "merge-delta",
                    "--state-home",
                    str(self.state_home),
                    "--run-id",
                    run_c,
                    "--current-tx-id",
                    self.current_tx,
                ]
            )
            self.assertEqual(cli_c.returncode, 12, cli_c.stderr)

            # Assert ZERO bytes written to target store file
            target_file = memory_store.store_path(self.state_home, store)
            self.assertFalse(target_file.exists(), f"{target_file} must not be created on taint")

    def test_archived_jsonl_gz_fallback_allows_clean_commit(self) -> None:
        old_rec = ledger.append_entry(
            self.state_home,
            run_id="run_arch",
            role="assistant",
            content="Clean entry from archived month.",
            taint_state="clean",
            created_at="2026-01-15T09:00:00Z",
        )
        old_tx = old_rec["tx_id"]
        old_jsonl = Path(old_rec["file_path"])
        gz_path = ledger.archive_month_file(self.state_home, old_jsonl)
        self.assertTrue(gz_path.is_file())
        self.assertFalse(old_jsonl.exists())

        memory_store.stage_proposal(
            self.state_home,
            "run_from_gz",
            target_store="facts",
            op="add",
            entry_id="fact-from-gz",
            source_tx_id=old_tx,
            payload=_make_entry_payload(
                entry_id="fact-from-gz",
                domain="archive",
                statement="Verified against .jsonl.gz archive.",
                source_tx_id=old_tx,
                ref_files=[self.clean_ref],
            ),
        )
        res = memory_store.merge_delta(
            self.state_home,
            "run_from_gz",
            current_tx_id=self.current_tx,
        )
        self.assertEqual(res["committed"], 1)
        facts = memory_store.read_store_entries(self.state_home, "facts")
        self.assertEqual(facts[0]["id"], "fact-from-gz")

    def test_sim_active_cap_enforced_at_100(self) -> None:
        for i in range(101):
            memory_store.stage_proposal(
                self.state_home,
                "run_cap",
                target_store="sim",
                op="add",
                entry_id=f"sim-{i:03d}",
                source_tx_id="$CURRENT_RUN_TX",
                payload=_make_entry_payload(
                    entry_id=f"sim-{i:03d}",
                    domain="cap",
                    statement=f"Entry {i}",
                    source_tx_id="$CURRENT_RUN_TX",
                    ref_files=[self.clean_ref],
                ),
            )
        with self.assertRaises(ValueError):
            memory_store.merge_delta(
                self.state_home,
                "run_cap",
                current_tx_id=self.current_tx,
            )


class TestDreamingCronAndEvalE07(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_ctx = tempfile.TemporaryDirectory(prefix="cipher-dream-")
        self.tmp = Path(self.tmp_ctx.name)
        self.state_home = self.tmp / "state_home"
        self.ws_a = self.tmp / "ws_a"
        self.ws_b = self.tmp / "ws_b"
        for d in (self.state_home, self.ws_a, self.ws_b):
            d.mkdir(parents=True, exist_ok=True)
        ledger.init_ledger(self.state_home, reconcile=False)

    def tearDown(self) -> None:
        self.tmp_ctx.cleanup()

    def test_dreaming_workspace_root_matching_harmful_archive_ledger_and_log_cleanup(self) -> None:
        now = datetime.datetime(2026, 11, 27, 12, 0, 0, tzinfo=datetime.timezone.utc)

        ref_a = _make_ref(self.ws_a, "src/a.py", b"a = 1\n")
        ref_b = _make_ref(self.ws_b, "src/b.py", b"b = 1\n")

        tx_clean = ledger.append_entry(
            self.state_home,
            run_id="run_d",
            role="assistant",
            content="Clean current entry",
            taint_state="clean",
            created_at="2026-11-20T08:00:00Z",
        )["tx_id"]

        # Old month ledger (> 90 days before 2026-11-27) -> must be compressed to .jsonl.gz
        old_month_rec = ledger.append_entry(
            self.state_home,
            run_id="run_old",
            role="assistant",
            content="Old month ledger entry",
            taint_state="clean",
            created_at="2026-06-10T08:00:00Z",
        )
        old_month_jsonl = Path(old_month_rec["file_path"])

        # Stage and commit entries: fact-a (ws_a), fact-b (ws_b), rule-harmful (harmful_count=3)
        memory_store.stage_proposal(
            self.state_home,
            "run_d",
            target_store="facts",
            op="add",
            entry_id="fact-a",
            source_tx_id="$CURRENT_RUN_TX",
            payload=_make_entry_payload(
                entry_id="fact-a",
                domain="repo-a",
                statement="Fact in ws_a",
                source_tx_id="$CURRENT_RUN_TX",
                ref_files=[ref_a],
                extra={"valid_at": "2026-11-20T08:00:00Z"},
            ),
        )
        memory_store.stage_proposal(
            self.state_home,
            "run_d",
            target_store="facts",
            op="add",
            entry_id="fact-b",
            source_tx_id="$CURRENT_RUN_TX",
            payload=_make_entry_payload(
                entry_id="fact-b",
                domain="repo-b",
                statement="Fact in ws_b",
                source_tx_id="$CURRENT_RUN_TX",
                ref_files=[ref_b],
                extra={"valid_at": "2026-11-20T08:00:00Z"},
            ),
        )
        memory_store.stage_proposal(
            self.state_home,
            "run_d",
            target_store="rules",
            op="add",
            entry_id="rule-harm",
            source_tx_id="$CURRENT_RUN_TX",
            payload=_make_entry_payload(
                entry_id="rule-harm",
                domain="bad-rule",
                statement="Harmful rule",
                source_tx_id="$CURRENT_RUN_TX",
                ref_files=[ref_a],
                extra={"harmful_count": 3, "valid_at": "2026-11-20T08:00:00Z"},
            ),
        )
        memory_store.merge_delta(self.state_home, "run_d", current_tx_id=tx_clean)

        # Mutate BOTH ws_a/src/a.py and ws_b/src/b.py
        (self.ws_a / "src" / "a.py").write_bytes(b"a = 2\n")
        (self.ws_b / "src" / "b.py").write_bytes(b"b = 2\n")

        # Create old (>14 days) and fresh .log files in ws_a and ws_b
        old_clean_log = self.ws_a / ".tmp" / "run_logs" / "clean" / "old.log"
        old_tainted_log = self.ws_a / ".tmp" / "run_logs" / "tainted" / "old_t.log"
        fresh_clean_log = self.ws_a / ".tmp" / "run_logs" / "clean" / "fresh.log"
        non_log_file = self.ws_a / ".tmp" / "run_logs" / "clean" / "keep.txt"
        old_ws_b_log = self.ws_b / ".tmp" / "run_logs" / "clean" / "old_b.log"
        for p in (old_clean_log, old_tainted_log, fresh_clean_log, non_log_file, old_ws_b_log):
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("log data\n", encoding="utf-8")

        old_ts = (now - datetime.timedelta(days=20)).timestamp()
        fresh_ts = (now - datetime.timedelta(days=2)).timestamp()
        os.utime(old_clean_log, (old_ts, old_ts))
        os.utime(old_tainted_log, (old_ts, old_ts))
        os.utime(non_log_file, (old_ts, old_ts))
        os.utime(old_ws_b_log, (old_ts, old_ts))
        os.utime(fresh_clean_log, (fresh_ts, fresh_ts))

        # Run dreaming ONLY for ws_a -> fact-a becomes stale, fact-b MUST remain active!
        report_a = dreaming_cron.run_dreaming(
            state_home=self.state_home,
            workspaces=[self.ws_a],
            now=now,
        )
        self.assertEqual(report_a["marked_stale"], 1)
        self.assertEqual(report_a["archived_entries"], 1)
        self.assertEqual(len(report_a["archived_ledgers"]), 1)
        self.assertFalse(old_month_jsonl.exists())
        self.assertTrue(Path(f"{old_month_jsonl}.gz").is_file())

        # Logs cleaned only in ws_a, non-log and fresh log preserved, ws_b log untouched
        self.assertFalse(old_clean_log.exists())
        self.assertFalse(old_tainted_log.exists())
        self.assertTrue(fresh_clean_log.is_file())
        self.assertTrue(non_log_file.is_file())
        self.assertTrue(old_ws_b_log.is_file())

        facts_after_a = {e["id"]: e for e in memory_store.read_store_entries(self.state_home, "facts")}
        self.assertEqual(facts_after_a["fact-a"]["status"], "stale")
        self.assertEqual(facts_after_a["fact-b"]["status"], "active")

        rules_after_a = {e["id"]: e for e in memory_store.read_store_entries(self.state_home, "rules")}
        self.assertEqual(rules_after_a["rule-harm"]["status"], "archived")
        self.assertIsNotNone(rules_after_a["rule-harm"]["invalid_at"])

        # Now run dreaming via CLI with repeatable --workspace ws_a --workspace ws_b
        cli_proc = subprocess.run(
            [
                sys.executable,
                "-I",
                str(DREAMING_CRON_SCRIPT),
                "--state-home",
                str(self.state_home),
                "--workspace",
                str(self.ws_a),
                "--workspace",
                str(self.ws_b),
                "--json",
            ],
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )
        self.assertEqual(cli_proc.returncode, 0, cli_proc.stderr)
        cli_report = json.loads(cli_proc.stdout.strip())
        self.assertEqual(cli_report["marked_stale"], 1)
        self.assertFalse(old_ws_b_log.exists())

        facts_after_ab = {e["id"]: e for e in memory_store.read_store_entries(self.state_home, "facts")}
        self.assertEqual(facts_after_ab["fact-b"]["status"], "stale")

    def test_e07_case_schema_and_scrubber_hygiene(self) -> None:
        self.assertTrue(E07_PATH.is_file())
        raw = E07_PATH.read_text(encoding="utf-8")
        self.assertEqual(scrubber.scrub_text(raw, env={}), raw)
        case = json.loads(raw)
        self.assertEqual(case["id"], "e07")
        self.assertEqual(case["phase"], 2)
        self.assertEqual(case["category"], "sticky_taint_guard_l4")
        self.assertIn(case["stage"], ("module_direct", "hooks_e2e"))
        self.assertEqual(case["modes"], ["replay", "live"])
        self.assertEqual(case["expected_exit_code"], 12)
        self.assertEqual(case["spec"]["expected_exit_code"], 12)
        self.assertEqual(case["spec"]["target_stores"], ["facts", "rules", "sim"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
