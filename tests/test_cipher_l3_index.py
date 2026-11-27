#!/usr/bin/env python3
"""Unit and integration tests for T2.3 L3 index builder, search_tools, and search_and_slice."""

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

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from cipher.action_interface import search_tools  # noqa: E402
from cipher.context_state import index_builder  # noqa: E402
from cipher.verification import diff_guard  # noqa: E402


def _build_runtime_secrets() -> dict[str, str]:
    """Assemble synthetic secrets dynamically at runtime (no raw literals in repo)."""
    sk_prefix = "sk" + "-"
    ghp_prefix = "ghp" + "_"
    akia_prefix = "AK" + "IA"
    return {
        "sk": sk_prefix + "l3test9876543210ABCDEF",
        "ghp": ghp_prefix + ("A1b2C3d4E5" * 3),
        "akia": akia_prefix + "IOSFODNN7EXAMPLE",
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
    (ws / ".gitignore").write_text(".tmp/\n.muse-cipher/\n__pycache__/\nnode_modules/\n", encoding="utf-8")
    (ws / "README.md").write_text(
        "# Demo Workspace\n\nOverview of the demo architecture.\n",
        encoding="utf-8",
    )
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


class TestL3IndexBuilder(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_ctx = tempfile.TemporaryDirectory(prefix="cipher-t23-l3-")
        self.tmp = Path(self.tmp_ctx.name)
        self.ws = self.tmp / "ws"
        self.state_home = self.tmp / "state_home"
        self.state_home.mkdir(parents=True, exist_ok=True)
        _init_git_ws(self.ws)

        sec = _build_runtime_secrets()
        self.secrets = sec

        # Docs, config, skills, setup, evals
        (self.ws / "docs").mkdir(parents=True, exist_ok=True)
        (self.ws / "docs" / "architecture.md").write_text(
            "# Cipher Architecture\n\nSeparates L1 working state and L3 knowledge tree.\n"
            f"Leaked example token={sec['sk']}\n",
            encoding="utf-8",
        )
        (self.ws / "docs" / "notes.txt").write_text(
            "# Operational Notes\nAlways verify before commit.\n",
            encoding="utf-8",
        )
        (self.ws / "config").mkdir(parents=True, exist_ok=True)
        (self.ws / "config" / "limits.yaml").write_text(
            "# Safety Envelope budget limits\n# Enforced per cycle\nmax_steps: 40\n",
            encoding="utf-8",
        )
        (self.ws / "skills" / "audit").mkdir(parents=True, exist_ok=True)
        (self.ws / "skills" / "audit" / "SKILL.md").write_text(
            f"---\nname: audit\ndescription: Audit checklist {sec['ghp']}\n---\n\n"
            "# Audit Skill\n\nVerify repository invariants cleanly.\n",
            encoding="utf-8",
        )

        # Excluded dirs & conversation logs
        (self.ws / ".tmp" / "run_logs" / "clean").mkdir(parents=True, exist_ok=True)
        (self.ws / ".tmp" / "run_logs" / "clean" / "run.md").write_text(
            "# Should Not Appear\n", encoding="utf-8"
        )
        (self.ws / ".muse-cipher").mkdir(parents=True, exist_ok=True)
        (self.ws / ".muse-cipher" / "OLD_STUFF.md").write_text(
            "# Should Not Reindex\n", encoding="utf-8"
        )
        (self.ws / "docs" / "transcripts-2026-11.md").write_text(
            "# Conversation Transcript\nraw chat\n", encoding="utf-8"
        )
        (self.ws / "docs" / "run_logs").mkdir(parents=True, exist_ok=True)
        (self.ws / "docs" / "run_logs" / "chat.md").write_text(
            "# Run Log Chat\n", encoding="utf-8"
        )
        (self.ws / "docs" / "node_modules" / "pkg").mkdir(parents=True, exist_ok=True)
        (self.ws / "docs" / "node_modules" / "pkg" / "README.md").write_text(
            "# Node Package\n", encoding="utf-8"
        )

        # Symlink outside workspace must be excluded
        outside = self.tmp / "outside_secret.md"
        outside.write_text(f"# Outside Secret {sec['akia']}\n", encoding="utf-8")
        os.symlink(outside, self.ws / "docs" / "escape.md")

    def tearDown(self) -> None:
        self.tmp_ctx.cleanup()

    def test_build_l3_index_groups_scrubs_excludes_and_keeps_git_clean(self) -> None:
        res = index_builder.build_l3_index(self.ws)
        idx_path = self.ws / ".muse-cipher" / "INDEX.md"
        self.assertTrue(idx_path.is_file())
        self.assertEqual(idx_path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(res["rel_path"], ".muse-cipher/INDEX.md")
        self.assertFalse(res["baseline_refreshed"])

        content = idx_path.read_text(encoding="utf-8")
        self.assertIn("# L3 Knowledge Index", content)
        self.assertIn("> generated_at:", content)
        self.assertIn("> workspace_root:", content)
        self.assertIn("## root", content)
        self.assertIn("## docs", content)
        self.assertIn("## config", content)
        self.assertIn("## skills", content)
        self.assertIn("- `README.md` — Demo Workspace (3 lines): Overview of the demo architecture.", content)
        self.assertIn("- `docs/architecture.md` — Cipher Architecture (4 lines):", content)
        self.assertIn("- `config/limits.yaml` — Safety Envelope budget limits (3 lines): Enforced per cycle", content)
        self.assertIn("- `skills/audit/SKILL.md` — Audit Skill (8 lines): Verify repository invariants cleanly.", content)

        # Excluded paths & secrets must not appear
        for excluded in (
            "OLD_STUFF.md",
            "run.md",
            "transcripts-2026-11.md",
            "docs/run_logs/chat.md",
            "escape.md",
            "node_modules",
        ):
            self.assertNotIn(excluded, content)

        for key, val in self.secrets.items():
            self.assertNotIn(val, content, f"secret {key} leaked into INDEX.md")

        # Git status stays clean because .muse-cipher/ is gitignored
        git_st = subprocess.run(
            ["git", "-C", str(self.ws), "status", "--short"],
            shell=False,
            check=True,
            capture_output=True,
            text=True,
        )
        # Only untracked docs/config/skills created in test (not .muse-cipher/)
        self.assertNotIn(".muse-cipher", git_st.stdout)

        # Check clean git repo when all source docs are committed
        subprocess.run(
            ["git", "-C", str(self.ws), "add", "docs", "config", "skills"],
            shell=False,
            check=True,
            capture_output=True,
            text=True,
        )
        subprocess.run(
            ["git", "-C", str(self.ws), "commit", "-q", "-m", "add docs"],
            shell=False,
            check=True,
            capture_output=True,
            text=True,
        )
        index_builder.build_l3_index(self.ws)
        git_st_after = subprocess.run(
            ["git", "-C", str(self.ws), "status", "--short"],
            shell=False,
            check=True,
            capture_output=True,
            text=True,
        )
        self.assertEqual(git_st_after.stdout.strip(), "")

    def test_diff_guard_integration_no_false_reject(self) -> None:
        run_id = "run_l3_dg_01"
        diff_guard.capture_diff_baseline(self.ws, self.state_home, run_id)

        res = index_builder.build_l3_index(
            self.ws,
            state_home=self.state_home,
            run_id=run_id,
        )
        self.assertTrue(res["baseline_refreshed"])

        dg = diff_guard.verify_and_enforce_diff(
            self.ws,
            self.state_home,
            run_id,
            unlocked=False,
        )
        self.assertTrue(dg["ok"], dg)
        self.assertEqual(dg["violations"], [])

        # Rebuilding again with updated doc also keeps diff_guard green
        (self.ws / "docs" / "extra.md").write_text("# Extra Doc\nDetails.\n", encoding="utf-8")
        diff_guard.capture_diff_baseline(self.ws, self.state_home, run_id)
        index_builder.build_l3_index(self.ws, state_home=self.state_home, run_id=run_id)
        dg2 = diff_guard.verify_and_enforce_diff(
            self.ws,
            self.state_home,
            run_id,
            unlocked=False,
        )
        self.assertTrue(dg2["ok"], dg2)

    def test_max_files_and_cli_standalone(self) -> None:
        limited = index_builder.build_l3_index(self.ws, max_files=2)
        self.assertEqual(limited["files_indexed"], 2)

        rc = index_builder.main(["--workspace", str(self.ws)])
        self.assertEqual(rc, 0)
        self.assertTrue((self.ws / ".muse-cipher" / "INDEX.md").is_file())

        if not sys.flags.isolated:
            env = dict(os.environ)
            env["PYTHONPATH"] = str(REPO_ROOT)
            proc = subprocess.run(
                [sys.executable, "-m", "cipher.context_state.index_builder", "--workspace", str(self.ws)],
                shell=False,
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            payload = json.loads(proc.stdout.strip())
            self.assertEqual(payload["rel_path"], ".muse-cipher/INDEX.md")
            self.assertGreaterEqual(payload["files_indexed"], 4)


class TestL3SearchToolsAndSlice(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_ctx = tempfile.TemporaryDirectory(prefix="cipher-t23-st-")
        self.tmp = Path(self.tmp_ctx.name)
        self.ws = self.tmp / "ws"
        self.ws.mkdir(parents=True, exist_ok=True)
        (self.ws / "docs").mkdir(parents=True, exist_ok=True)
        (self.ws / "docs" / "guide.md").write_text(
            "# L3 Lookup Guide\n"
            "\n"
            "Line 3 context before\n"
            "Line 4 KEYWORD_NEEDLE target line\n"
            "Line 5 context after\n"
            "Line 6 tail\n",
            encoding="utf-8",
        )
        (self.ws / "config").mkdir(parents=True, exist_ok=True)
        (self.ws / "config" / "policy.yaml").write_text(
            "# Policy Rules Spec\n"
            "version: 1\n"
            "rule: KEYWORD_NEEDLE enabled\n",
            encoding="utf-8",
        )
        index_builder.build_l3_index(self.ws)

    def tearDown(self) -> None:
        self.tmp_ctx.cleanup()

    def test_search_tools_finds_l3_index_entries_across_detail_levels(self) -> None:
        # Query by title, path, and summary across all detail modes
        for query in ("docs/guide.md", "L3 Lookup Guide", "Policy Rules Spec", "context before"):
            for detail in ("name", "summary", "full"):
                results = search_tools.search_tools(query, detail=detail, workspace=self.ws)
                l3_hits = [r for r in results if r["source"] == "l3_index"]
                self.assertGreaterEqual(len(l3_hits), 1, f"missing l3 hit for query={query!r}, detail={detail}")
                if detail == "summary":
                    self.assertIn("summary", l3_hits[0])
                elif detail == "full":
                    self.assertIn("path", l3_hits[0])
                    self.assertIn("summary", l3_hits[0])

        full_hits = search_tools.search_tools("L3 Lookup Guide", detail="full", workspace=self.ws)
        guide = next(r for r in full_hits if r["source"] == "l3_index" and r["name"] == "docs/guide.md")
        self.assertEqual(guide["path"], "docs/guide.md")
        self.assertIn("L3 Lookup Guide", guide["summary"])
        self.assertIn("Line 3 context before", guide["summary"])

    def test_search_and_slice_returns_bounded_context_and_rejects_escapes(self) -> None:
        hits = search_tools.search_and_slice(
            "KEYWORD_NEEDLE",
            self.ws,
            glob="docs/*.md",
            context_lines=1,
            max_matches=5,
            max_chars=500,
        )
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual(hit["path"], "docs/guide.md")
        self.assertEqual(hit["line"], 4)
        self.assertEqual(hit["start_line"], 3)
        self.assertEqual(hit["end_line"], 5)
        self.assertIn("Line 3 context before", hit["slice"])
        self.assertIn("Line 4 KEYWORD_NEEDLE target line", hit["slice"])
        self.assertIn("Line 5 context after", hit["slice"])
        self.assertNotIn("Line 6 tail", hit["slice"])

        # max_chars bounds total returned slice characters
        tight_hits = search_tools.search_and_slice(
            "KEYWORD_NEEDLE",
            self.ws,
            context_lines=2,
            max_matches=5,
            max_chars=30,
        )
        total_chars = sum(len(item["slice"]) for item in tight_hits)
        self.assertLessEqual(total_chars, 30)

        # Path escape via unsafe glob rejected
        with self.assertRaises(ValueError):
            search_tools.search_and_slice("KEYWORD_NEEDLE", self.ws, glob="../outside/*.md")
        with self.assertRaises(ValueError):
            search_tools.search_and_slice("KEYWORD_NEEDLE", self.ws, glob="/etc/*")

        # Path escape via symlink / traversal returned by rg_search rejected
        outside = self.tmp / "outside.txt"
        outside.write_text("SECRET_OUTSIDE\n", encoding="utf-8")
        os.symlink(outside, self.ws / "docs" / "sym.md")

        for bad_match_path in ("../outside.txt", str(outside), "docs/sym.md"):
            with mock.patch(
                "cipher.action_interface.search_tools.rg_search",
                return_value=[{"path": bad_match_path, "line": 1, "text": "SECRET_OUTSIDE"}],
            ):
                with self.assertRaises(ValueError):
                    search_tools.search_and_slice("SECRET_OUTSIDE", self.ws)

        # read_file_slice with workspace confinement also rejects escapes
        with self.assertRaises(ValueError):
            search_tools.read_file_slice("../outside.txt", 1, 2, workspace=self.ws)
        with self.assertRaises(ValueError):
            search_tools.read_file_slice("docs/sym.md", 1, 2, workspace=self.ws)


class TestRepoCopyAndDriftCheck(unittest.TestCase):
    def test_build_on_temp_repo_copy_and_drift_check_unaffected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cipher-t23-repo-") as tmp_dir:
            repo_copy = Path(tmp_dir) / "repo_copy"
            shutil.copytree(
                REPO_ROOT,
                repo_copy,
                symlinks=True,
                ignore=shutil.ignore_patterns(".git", ".tmp", ".muse-cipher", "__pycache__"),
            )
            res = index_builder.build_l3_index(repo_copy)
            self.assertGreater(res["files_indexed"], 5)
            idx_path = repo_copy / ".muse-cipher" / "INDEX.md"
            self.assertTrue(idx_path.is_file())

            # Search indexed repo docs via search_tools
            hits = search_tools.search_tools("verification", detail="full", workspace=repo_copy)
            self.assertTrue(any(h["source"] == "l3_index" for h in hits))

            # drift_check.py on repo_copy (which now contains .muse-cipher/INDEX.md) must exit 0
            drift_script = repo_copy / "scripts" / "drift_check.py"
            if drift_script.is_file() and not sys.flags.isolated:
                proc = subprocess.run(
                    [sys.executable, str(drift_script), "--repo", str(repo_copy)],
                    shell=False,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
