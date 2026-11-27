#!/usr/bin/env python3
"""Unit tests for T2.2 Muse Cipher L2 ledger and raw_rag modules."""

from __future__ import annotations

import base64
import datetime
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cipher.action_interface import scrubber  # noqa: E402
from cipher.context_state import home_resolver, ledger, raw_rag  # noqa: E402
from cipher.context_state.io_safe import connect_sqlite_wal  # noqa: E402

_ULID_REGEX = re.compile(r"^[0-7][0-9A-HJKMNP-TV-Z]{25}$")


def _build_runtime_secrets() -> dict[str, str]:
    """Assemble synthetic secrets dynamically at runtime (no raw literals in repo)."""
    sk_prefix = "sk" + "-"
    ghp_prefix = "ghp" + "_"
    pem_begin = "-----BEGIN " + "RSA PRIVATE KEY-----"
    pem_end = "-----END " + "RSA PRIVATE KEY-----"
    pem_body = base64.b64encode(b"synthetic-ledger-test-key-0123456789").decode("ascii")
    env_tok = "dyn" + "Ledger" + "RuntimeSecret" + "88"
    return {
        "sk": sk_prefix + "ledgerTest9876543210ABCDE",
        "ghp": ghp_prefix + ("A1b2C3d4E5" * 3),
        "pem_raw": f"{pem_begin}\n{pem_body}\n{pem_end}",
        "env_tok": env_tok,
    }


class TestLedgerAndRawRag(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_ctx = tempfile.TemporaryDirectory(prefix="cipher-t22-l2-")
        self.state_home = Path(self.tmp_ctx.name) / "state_home"
        self.state_home.mkdir(parents=True, exist_ok=True)
        ledger.init_ledger(self.state_home)

    def tearDown(self) -> None:
        self.tmp_ctx.cleanup()

    def test_generate_ulid_format_and_scrubber_safe(self) -> None:
        seen: set[str] = set()
        for i in range(10):
            ts_ms = 1_760_000_000_000 + i
            ulid = ledger.generate_ulid(ts_ms=ts_ms)
            self.assertEqual(len(ulid), 26)
            self.assertRegex(ulid, _ULID_REGEX)
            self.assertNotIn(ulid, seen)
            seen.add(ulid)

            msg = f"Record tx_id={ulid} committed cleanly."
            self.assertEqual(scrubber.scrub_text(msg), msg)

        # Boundary timestamps (0 and 48-bit max)
        self.assertRegex(ledger.generate_ulid(ts_ms=0), _ULID_REGEX)
        self.assertRegex(ledger.generate_ulid(ts_ms=(1 << 48) - 1), _ULID_REGEX)
        with self.assertRaises(ValueError):
            ledger.generate_ulid(ts_ms=-1)
        with self.assertRaises(ValueError):
            ledger.generate_ulid(ts_ms=(1 << 48))

    def test_append_scrubs_indexes_offsets_and_enforces_monotonic_taint(self) -> None:
        sec = _build_runtime_secrets()
        env = {"LEDGER_TEST_TOKEN": sec["env_tok"]}

        e1 = ledger.append_entry(
            self.state_home,
            run_id="run_l2_01",
            role="assistant",
            content=f"Investigated auth failure with token {sec['sk']} and {sec['env_tok']}.",
            metadata={"api_key": sec["ghp"], "pem": sec["pem_raw"], "step": 1},
            created_at="2026-11-10T10:00:00Z",
            env=env,
        )
        e2 = ledger.append_entry(
            self.state_home,
            run_id="run_l2_02",
            role="tool",
            content="External payload fetched from untrusted docs about sqlite WAL.",
            taint_state="tainted_external",
            created_at="2026-11-10T10:05:00Z",
        )

        # Monotonic taint enforcement when session taint is already tainted_external
        home_resolver.raise_taint(
            self.state_home,
            "run_l2_03",
            reason="external web read",
            source="fetch_url",
        )
        e3 = ledger.append_entry(
            self.state_home,
            run_id="run_l2_03",
            role="assistant",
            content="Summary after external read on sqlite recovery.",
            taint_state="clean",  # Must be forced to tainted_external
            created_at="2026-11-10T10:10:00Z",
        )
        e4 = ledger.append_entry(
            self.state_home,
            run_id="run_l2_03",
            role="user",
            content="Follow-up note inheriting session taint.",
            taint_state=None,
            created_at="2026-11-10T10:15:00Z",
        )

        self.assertEqual(e1["taint_state"], "clean")
        self.assertEqual(e2["taint_state"], "tainted_external")
        self.assertEqual(e3["taint_state"], "tainted_external")
        self.assertEqual(e4["taint_state"], "tainted_external")

        self.assertEqual(ledger.get_tx_taint(self.state_home, e1["tx_id"]), "clean")
        self.assertEqual(ledger.get_tx_taint(self.state_home, e2["tx_id"]), "tainted_external")
        self.assertIsNone(ledger.get_tx_taint(self.state_home, "01AAAAAAAAAAAAAAAAAAAAAAAA"))

        jsonl_path = self.state_home / "ledger" / "transcripts-2026-11.jsonl"
        self.assertTrue(jsonl_path.is_file())
        self.assertEqual(jsonl_path.stat().st_mode & 0o777, 0o600)
        raw_text = jsonl_path.read_text(encoding="utf-8")
        for s_val in sec.values():
            self.assertNotIn(s_val, raw_text)
            self.assertNotIn(s_val, e1["content"])
            self.assertNotIn(s_val, json.dumps(e1["metadata"]))

        # Verify exact byte_offset & line_no
        raw_bytes = jsonl_path.read_bytes()
        for idx, entry in enumerate((e1, e2, e3, e4), start=1):
            self.assertEqual(entry["line_no"], idx)
            offset = entry["byte_offset"]
            line_end = raw_bytes.index(b"\n", offset)
            line_slice = raw_bytes[offset:line_end]
            self.assertEqual(hashlib.sha256(line_slice).hexdigest(), entry["sha256"])
            parsed = json.loads(line_slice.decode("utf-8"))
            self.assertEqual(parsed["tx_id"], entry["tx_id"])

        # Verify SQLite tx_index & tx_fts
        conn = connect_sqlite_wal(ledger.tx_index_db_path(self.state_home))
        try:
            idx_count = conn.execute("SELECT COUNT(*) FROM tx_index").fetchone()[0]
            fts_count = conn.execute("SELECT COUNT(*) FROM tx_fts").fetchone()[0]
            self.assertEqual(idx_count, 4)
            self.assertEqual(fts_count, 4)
            fts_text = " ".join(
                r[0] for r in conn.execute("SELECT content FROM tx_fts").fetchall()
            )
            for s_val in sec.values():
                self.assertNotIn(s_val, fts_text)
        finally:
            conn.close()

        # ledger.lock persists and is never unlinked
        self.assertTrue(ledger.ledger_lock_path(self.state_home).exists())

    def test_crash_recovery_reconcile_idempotent_zero_bm25_duplicates(self) -> None:
        base = ledger.append_entry(
            self.state_home,
            run_id="run_rec_01",
            role="assistant",
            content="Initial committed entry before crash.",
            created_at="2026-11-11T09:00:00Z",
        )
        jsonl_path = Path(base["file_path"])

        # Simulate crash: write 1 valid JSONL line directly without indexing SQLite
        crashed_tx_id = ledger.generate_ulid()
        crashed_record = {
            "tx_id": crashed_tx_id,
            "run_id": "run_rec_01",
            "role": "assistant",
            "content": "Crash tail recovery unique phrase xylophone_quartz.",
            "taint_state": "clean",
            "created_at": "2026-11-11T09:01:00Z",
            "metadata": {},
        }
        with open(jsonl_path, "ab") as fh:
            fh.write((json.dumps(crashed_record, ensure_ascii=False) + "\n").encode("utf-8"))

        # Run reconcile_ledger twice consecutively
        r1 = ledger.reconcile_ledger(self.state_home)
        self.assertEqual(r1, {"indexed_missing": 1, "orphans_removed": 0})

        r2 = ledger.reconcile_ledger(self.state_home)
        self.assertEqual(r2, {"indexed_missing": 0, "orphans_removed": 0})

        conn = connect_sqlite_wal(ledger.tx_index_db_path(self.state_home))
        try:
            idx_cnt = conn.execute(
                "SELECT COUNT(*) FROM tx_index WHERE tx_id = ?",
                (crashed_tx_id,),
            ).fetchone()[0]
            fts_cnt = conn.execute(
                "SELECT COUNT(*) FROM tx_fts WHERE tx_id = ?",
                (crashed_tx_id,),
            ).fetchone()[0]
            self.assertEqual(idx_cnt, 1)
            self.assertEqual(fts_cnt, 1)
        finally:
            conn.close()

        # Startup init_ledger(reconcile=True) also remains idempotent
        r3 = ledger.init_ledger(self.state_home, reconcile=True)
        self.assertEqual(r3, {"indexed_missing": 0, "orphans_removed": 0})

        rec = ledger.read_tx_record(self.state_home, crashed_tx_id)
        self.assertIsNotNone(rec)
        assert rec is not None
        self.assertIn("xylophone_quartz", rec["content"])

    def test_atomic_archiving_and_concurrent_filenotfound_fallback(self) -> None:
        old_entry = ledger.append_entry(
            self.state_home,
            run_id="run_arch_01",
            role="assistant",
            content="Historical architectural note alpha_obsidian from January.",
            created_at="2026-01-15T12:00:00Z",
        )
        old_entry_2 = ledger.append_entry(
            self.state_home,
            run_id="run_arch_01",
            role="user",
            content="Second January entry beta_topaz for offset verification.",
            created_at="2026-01-16T12:00:00Z",
        )
        recent_entry = ledger.append_entry(
            self.state_home,
            run_id="run_arch_02",
            role="assistant",
            content="Recent November note gamma_emerald.",
            created_at="2026-11-20T12:00:00Z",
        )

        old_jsonl = Path(old_entry["file_path"])
        recent_jsonl = Path(recent_entry["file_path"])
        now = datetime.datetime(2026, 11, 27, 12, 0, 0, tzinfo=datetime.timezone.utc)

        archived_paths = ledger.archive_old_months(self.state_home, older_than_days=90, now=now)
        expected_gz = Path(f"{old_jsonl}.gz")
        self.assertEqual(archived_paths, [expected_gz])
        self.assertTrue(expected_gz.is_file())
        self.assertEqual(expected_gz.stat().st_mode & 0o777, 0o600)
        self.assertFalse(old_jsonl.exists())
        self.assertTrue(recent_jsonl.is_file())

        # Verify tx_index points to .jsonl.gz and preserves tx_id + archived_at
        conn = connect_sqlite_wal(ledger.tx_index_db_path(self.state_home))
        try:
            row1 = conn.execute(
                "SELECT file_path, archived_at FROM tx_index WHERE tx_id = ?",
                (old_entry["tx_id"],),
            ).fetchone()
            row2 = conn.execute(
                "SELECT file_path, archived_at FROM tx_index WHERE tx_id = ?",
                (old_entry_2["tx_id"],),
            ).fetchone()
            self.assertIsNotNone(row1)
            self.assertIsNotNone(row2)
            assert row1 is not None and row2 is not None
            self.assertEqual(row1[0], str(expected_gz))
            self.assertEqual(row2[0], str(expected_gz))
            self.assertIsNotNone(row1[1])
        finally:
            conn.close()

        # Read directly from archived .jsonl.gz & search via raw_rag
        rec2 = ledger.read_tx_record(self.state_home, old_entry_2["tx_id"])
        self.assertIsNotNone(rec2)
        assert rec2 is not None
        self.assertIn("beta_topaz", rec2["content"])
        self.assertEqual(rec2["file_path"], str(expected_gz))

        rag_arch = raw_rag.search_ledger(self.state_home, "beta_topaz")
        self.assertEqual(rag_arch["retrieval_mode"], "bm25-fts5-baseline")
        self.assertEqual(len(rag_arch["hits"]), 1)
        self.assertEqual(rag_arch["hits"][0]["tx_id"], old_entry_2["tx_id"])

        # Simulate FileNotFoundError race #1: tx_index still points to .jsonl while .jsonl was unlinked & .jsonl.gz exists
        conn = connect_sqlite_wal(ledger.tx_index_db_path(self.state_home))
        try:
            with conn:
                conn.execute(
                    "UPDATE tx_index SET file_path = ? WHERE tx_id = ?",
                    (str(old_jsonl), old_entry["tx_id"]),
                )
        finally:
            conn.close()

        raced_rec = ledger.read_tx_record(self.state_home, old_entry["tx_id"])
        self.assertIsNotNone(raced_rec)
        assert raced_rec is not None
        self.assertIn("alpha_obsidian", raced_rec["content"])
        self.assertEqual(raced_rec["file_path"], str(expected_gz))

        raced_rag = raw_rag.search_ledger(self.state_home, "alpha_obsidian")
        self.assertEqual(len(raced_rag["hits"]), 1)
        self.assertEqual(raced_rag["hits"][0]["tx_id"], old_entry["tx_id"])

        # Simulate FileNotFoundError race #2: initial _query_tx_index_row saw stale .jsonl, re-query sees .jsonl.gz
        stale_row = {
            "tx_id": old_entry["tx_id"],
            "file_path": str(old_jsonl),
            "byte_offset": old_entry["byte_offset"],
            "line_no": old_entry["line_no"],
            "sha256": old_entry["sha256"],
            "taint_state": "clean",
            "created_at": old_entry["created_at"],
            "archived_at": None,
        }
        fresh_row = dict(stale_row)
        fresh_row["file_path"] = str(expected_gz)
        fresh_row["archived_at"] = "2026-11-27T12:00:00Z"

        with mock.patch.object(
            ledger, "_query_tx_index_row", side_effect=[stale_row, fresh_row]
        ) as q_mock:
            requeried = ledger.read_tx_record(self.state_home, old_entry["tx_id"])
            self.assertEqual(q_mock.call_count, 2)
            self.assertIsNotNone(requeried)
            assert requeried is not None
            self.assertIn("alpha_obsidian", requeried["content"])

    def test_orphan_jsonl_cleanup_when_gz_already_indexed(self) -> None:
        entry = ledger.append_entry(
            self.state_home,
            run_id="run_orphan_01",
            role="assistant",
            content="Orphan cleanup record delta_cobalt.",
            created_at="2026-02-05T08:00:00Z",
        )
        jsonl_path = Path(entry["file_path"])
        raw_bytes = jsonl_path.read_bytes()

        gz_path = ledger.archive_month_file(self.state_home, jsonl_path)
        self.assertTrue(gz_path.is_file())
        self.assertFalse(jsonl_path.exists())

        # Recreate orphan .jsonl alongside valid .jsonl.gz (simulating crash right before os.unlink)
        jsonl_path.write_bytes(raw_bytes)
        self.assertTrue(jsonl_path.is_file())

        summary = ledger.reconcile_ledger(self.state_home)
        self.assertEqual(summary["orphans_removed"], 1)
        self.assertEqual(summary["indexed_missing"], 0)
        self.assertFalse(jsonl_path.exists())
        self.assertTrue(gz_path.is_file())

        # Record remains intact
        rec = ledger.read_tx_record(self.state_home, entry["tx_id"])
        self.assertIsNotNone(rec)
        assert rec is not None
        self.assertIn("delta_cobalt", rec["content"])

    def test_raw_rag_search_taint_caps_and_special_chars(self) -> None:
        clean_ids: list[str] = []
        for i in range(7):
            rec = ledger.append_entry(
                self.state_home,
                run_id="run_rag_clean",
                role="assistant",
                content=f"Clean diagnostic item {i} keyword_phoenix with details.",
                taint_state="clean",
                created_at=f"2026-11-21T10:0{i}:00Z",
            )
            clean_ids.append(rec["tx_id"])

        tainted_rec = ledger.append_entry(
            self.state_home,
            run_id="run_rag_tainted",
            role="tool",
            content="Untrusted external keyword_dragon report from third party.",
            taint_state="tainted_external",
            created_at="2026-11-21T11:00:00Z",
        )

        # Clean-only query -> any_tainted == False, top_k hard-capped at 5
        res_clean = raw_rag.search_ledger(self.state_home, "keyword_phoenix", top_k=20)
        self.assertEqual(res_clean["retrieval_mode"], "bm25-fts5-baseline")
        self.assertEqual(res_clean["top_k"], 5)
        self.assertFalse(res_clean["any_tainted"])
        self.assertEqual(len(res_clean["hits"]), 5)
        for hit in res_clean["hits"]:
            self.assertEqual(hit["taint_state"], "clean")
            self.assertIn("tx_id", hit)
            self.assertIn("score", hit)
            self.assertIn("snippet", hit)
            self.assertIn("content", hit)

        # Hit includes tainted_external -> any_tainted == True
        res_tainted = raw_rag.search_ledger(self.state_home, "keyword_dragon")
        self.assertTrue(res_tainted["any_tainted"])
        self.assertEqual(len(res_tainted["hits"]), 1)
        self.assertEqual(res_tainted["hits"][0]["tx_id"], tainted_rec["tx_id"])

        # include_tainted=False filters tainted records out
        res_no_taint = raw_rag.search_ledger(
            self.state_home, "keyword_dragon", include_tainted=False
        )
        self.assertFalse(res_no_taint["any_tainted"])
        self.assertEqual(res_no_taint["hits"], [])

        # max_chars cap respected
        res_capped = raw_rag.search_ledger(
            self.state_home, "keyword_phoenix", top_k=5, max_chars=90
        )
        total_chars = sum(len(h["content"]) for h in res_capped["hits"])
        self.assertLessEqual(total_chars, 90)
        self.assertGreater(len(res_capped["hits"]), 0)

        # Special characters & FTS5 operators MUST NOT trigger OperationalError
        for weird_q in (
            'keyword_phoenix - : "foo/bar.py" (NOT OR AND) * ^ + [test]',
            "foo:bar baz/qux-1.2.3",
            "NOT AND OR NEAR",
            "--- ::: /// ... \"\"\" *** ()",
            "",
        ):
            res_weird = raw_rag.search_ledger(self.state_home, weird_q)
            self.assertEqual(res_weird["retrieval_mode"], "bm25-fts5-baseline")
            self.assertIsInstance(res_weird["hits"], list)


if __name__ == "__main__":
    unittest.main(verbosity=2)
