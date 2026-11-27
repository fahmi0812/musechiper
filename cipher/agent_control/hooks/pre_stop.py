#!/usr/bin/env python3
"""Pre-stop lifecycle hook: deterministic features/diff -> citations -> Seal -> L2 ledger -> decision.tsv -> L4 commit."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Any, Mapping

SNAPSHOT_ROOT = next(
    p for p in Path(__file__).resolve().parents
    if (p / "cipher" / "__init__.py").is_file() and (p / "config").is_dir()
)
sys.path = [str(SNAPSHOT_ROOT)] + [p for p in sys.path if p and p != str(SNAPSHOT_ROOT)]

from cipher.action_interface import scrubber  # noqa: E402
from cipher.agent_control import sidechat_dispatcher  # noqa: E402
from cipher.context_state import home_resolver, io_safe, ledger, memory_store  # noqa: E402
from cipher.verification import citation_check, diff_guard, features_store  # noqa: E402

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_CONTRACT = 2
EXIT_PREMATURE_ABSTENTION = 3
EXIT_DIFF_VIOLATION = 11
EXIT_TAINT_VIOLATION = 12


def _read_repro_unlocked(state_home: Path, safe_run_id: str) -> bool:
    ev_path = state_home / "runs" / safe_run_id / "repro_evidence.json"
    if not ev_path.is_file() or ev_path.is_symlink():
        return False
    try:
        ev = json.loads(ev_path.read_text(encoding="utf-8"))
        return isinstance(ev, dict) and (ev.get("unlocked") is True)
    except (OSError, ValueError, json.JSONDecodeError):
        return False


def _pre_stop_state_path(state_home: Path, safe_run_id: str) -> Path:
    return state_home / "runs" / safe_run_id / "pre_stop_state.json"


def _load_pre_stop_state(path: Path) -> dict[str, Any]:
    if not path.is_file() or path.is_symlink():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError, json.JSONDecodeError):
        return {}


def _git_diff_head(workspace: Path) -> str:
    if not (workspace / ".git").exists():
        return ""
    proc = subprocess.run(
        ["git", *diff_guard.HARDENED_GIT_FLAGS, "-C", str(workspace), "diff", "--no-ext-diff", "HEAD"],
        shell=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    return proc.stdout if proc.returncode == 0 else ""


def _record_step5_and_decision_log(
    *,
    home: Path,
    safe_run_id: str,
    current_taint: str,
    summary_text: str,
    metadata: dict[str, Any],
    skip_decision_log: bool,
    tier: str,
    sidechat_count: int,
    abstained: bool,
    verification_scope: str,
    outcome: str,
    env: Mapping[str, str],
) -> tuple[str, bool, dict[str, Any] | None]:
    """Append L2 entry (or reuse matching-taint tx_id on idempotent retry) and optionally write decision.tsv."""
    state_path = _pre_stop_state_path(home, safe_run_id)

    with io_safe.run_state_lock(home, safe_run_id) as lock_path:
        prev = _load_pre_stop_state(state_path)
        prev_tx_id = prev.get("tx_id")
        reused_tx_id: str | None = None
        if isinstance(prev_tx_id, str) and prev_tx_id.strip():
            try:
                rec = ledger.read_tx_record(home, prev_tx_id.strip())
                if rec is not None and rec.get("taint_state") == current_taint:
                    reused_tx_id = prev_tx_id.strip()
            except (OSError, ValueError, FileNotFoundError):
                reused_tx_id = None

        if reused_tx_id is not None:
            tx_id = reused_tx_id
        else:
            ledger_entry = ledger.append_entry(
                home,
                run_id=safe_run_id,
                role="assistant",
                content=summary_text,
                taint_state=current_taint,
                metadata=metadata,
                env=env,
            )
            tx_id = str(ledger_entry["tx_id"])

        already_logged = bool(prev.get("decision_log_written")) and (reused_tx_id is not None)
        decision_log_written = already_logged

        if not skip_decision_log and not already_logged:
            decision_script = SNAPSHOT_ROOT / "scripts" / "decision_log.py"
            tier_norm = str(tier).strip().upper()
            tier_used = tier_norm if tier_norm in {"R0", "R1", "R2"} else "unknown"
            abstained_str = "1" if abstained else "0"
            note_val = f"tx_id={tx_id}"

            cmd = [
                sys.executable,
                "-I",
                str(decision_script),
                "cycle",
                "--run-id",
                safe_run_id,
                "--outcome",
                outcome,
                "--verification-scope",
                verification_scope,
                "--tier-used",
                tier_used,
                "--sidechat-count",
                str(max(0, int(sidechat_count))),
                "--abstained",
                abstained_str,
                "--hypothesis",
                scrubber.scrub_text(summary_text, env=env)[:200],
                "--note",
                note_val,
                "--file",
                str(home / "decision.tsv"),
            ]
            proc = subprocess.run(
                cmd,
                shell=False,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            if proc.returncode != 0:
                return (
                    tx_id,
                    False,
                    {
                        "returncode": proc.returncode,
                        "stderr": (proc.stderr or proc.stdout).strip(),
                    },
                )
            decision_log_written = True

        io_safe.atomic_write_json(
            state_path,
            {
                "schema_version": 1,
                "run_id": safe_run_id,
                "tx_id": tx_id,
                "taint_state": current_taint,
                "decision_log_written": decision_log_written,
            },
            mode=0o600,
            lock_path=lock_path,
        )
        return tx_id, decision_log_written, None


def run_pre_stop(
    *,
    workspace: str | Path,
    state_home: str | Path | None = None,
    run_id: str,
    summary_text: str = "run completed",
    verify_features: bool = False,
    claims_json: str | Path | None = None,
    claims: list[dict[str, Any]] | None = None,
    abstained: bool = False,
    searches_performed: int | None = None,
    min_searches_for_abstain: int = 2,
    run_seal: bool = False,
    tier: str = "R1",
    seal_backend: str = "replay_stub",
    seal_endpoint: str | None = None,
    seal_diff_file: str | Path | None = None,
    seal_t1_file: str | Path | None = None,
    seal_replay_response: dict[str, Any] | None = None,
    skip_decision_log: bool = False,
    outcome: str | None = None,
    verification_scope: str | None = None,
    repo: str | Path | None = None,
    allow_sandbox_fallback: bool = True,
    force_fallback: bool = False,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Execute pre_stop Step 1 -> Step 6 and return structured verdict with exit_code."""
    environ = os.environ if env is None else env
    safe_run_id = io_safe.validate_run_id(run_id)
    ws = Path(workspace)
    home = Path(state_home).expanduser() if state_home is not None else home_resolver.resolve_state_home(environ)
    repo_path = Path(repo) if repo is not None else None

    # STEP 1: Host Deterministic Verification (diff_guard + features_store)
    bpath = home / "runs" / safe_run_id / "diff_baseline.json"
    if bpath.is_file():
        unlocked = _read_repro_unlocked(home, safe_run_id)
        diff_res = diff_guard.verify_and_enforce_diff(
            ws,
            home,
            safe_run_id,
            unlocked=unlocked,
            protected_paths_file=SNAPSHOT_ROOT / "config" / "protected_paths.txt",
        )
        if not diff_res.get("ok"):
            return {
                "ok": False,
                "status": "DIFF_VIOLATION",
                "tx_id": None,
                "taint_state": home_resolver.read_taint(home, safe_run_id),
                "features_ok": False,
                "diff_guard": diff_res,
                "citations": None,
                "seal": None,
                "l4_commit": None,
                "decision_log_written": False,
                "exit_code": EXIT_DIFF_VIOLATION,
            }

    features_ok: bool | None = None
    verified_features: list[dict[str, Any]] = []
    fpath = home / "runs" / safe_run_id / "features.json"
    if fpath.is_file():
        try:
            store = features_store.load_features(home, safe_run_id)
            for feat in store.get("features", []):
                if not isinstance(feat, dict):
                    raise ValueError("Invalid feature entry in features.json")
                fid = str(feat.get("id", ""))
                already_verified = (feat.get("passes") is True) and (feat.get("verified_by_host") is True)
                if verify_features or not already_verified:
                    res_feat = features_store.verify_feature(
                        home,
                        safe_run_id,
                        fid,
                        workspace=ws,
                        repo=repo_path,
                        allow_sandbox_fallback=allow_sandbox_fallback,
                        force_fallback=force_fallback,
                    )
                    verified_features.append(res_feat)
                else:
                    verified_features.append(dict(feat))
        except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
            return {
                "ok": False,
                "status": "FEATURES_FAILED",
                "reason": str(exc),
                "tx_id": None,
                "taint_state": home_resolver.read_taint(home, safe_run_id),
                "features_ok": False,
                "features": verified_features,
                "citations": None,
                "seal": None,
                "l4_commit": None,
                "decision_log_written": False,
                "exit_code": EXIT_FAILED,
            }

        features_ok = features_store.all_features_pass(home, safe_run_id)
        if not features_ok:
            return {
                "ok": False,
                "status": "FEATURES_FAILED",
                "reason": "One or more features failed host verification",
                "tx_id": None,
                "taint_state": home_resolver.read_taint(home, safe_run_id),
                "features_ok": False,
                "features": verified_features,
                "citations": None,
                "seal": None,
                "l4_commit": None,
                "decision_log_written": False,
                "exit_code": EXIT_FAILED,
            }

    # STEP 2: citation_check (Evidence-or-Abstain)
    citations_res: dict[str, Any] | None = None
    effective_abstained = bool(abstained)
    if claims_json is not None or claims is not None or abstained:
        eff_claims: list[dict[str, Any]] = list(claims) if claims is not None else []
        json_abstained = False
        json_searches = 0
        if claims_json is not None:
            try:
                loaded_claims, json_abstained, json_searches = citation_check._load_claims_payload(
                    Path(claims_json)
                )
                if claims is None:
                    eff_claims = loaded_claims
            except (OSError, ValueError, json.JSONDecodeError) as exc:
                return {
                    "ok": False,
                    "status": "CITATION_FAILED",
                    "reason": str(exc),
                    "tx_id": None,
                    "taint_state": home_resolver.read_taint(home, safe_run_id),
                    "features_ok": features_ok,
                    "citations": {"ok": False, "status": "INVALID_CLAIMS_INPUT", "reason": str(exc)},
                    "seal": None,
                    "l4_commit": None,
                    "decision_log_written": False,
                    "exit_code": EXIT_FAILED,
                }

        effective_abstained = bool(abstained or json_abstained)
        eff_searches = searches_performed if searches_performed is not None else json_searches
        citations_res = citation_check.verify_citations(
            claims=eff_claims,
            workspace=ws,
            state_home=home,
            run_id=safe_run_id,
            abstained=effective_abstained,
            searches_performed=eff_searches,
            min_searches_for_abstain=min_searches_for_abstain,
        )
        if not citations_res.get("ok"):
            return {
                "ok": False,
                "status": str(citations_res.get("status", "CITATION_FAILED")),
                "tx_id": None,
                "taint_state": home_resolver.read_taint(home, safe_run_id),
                "features_ok": features_ok,
                "citations": citations_res,
                "seal": None,
                "l4_commit": None,
                "decision_log_written": False,
                "exit_code": int(citations_res.get("exit_code", EXIT_FAILED)) or EXIT_FAILED,
            }

    # STEP 3: Optional Seal fresh-context evaluator (when --run-seal & tier == R2)
    seal_res: dict[str, Any] | None = None
    tier_norm = str(tier).strip().upper()
    if run_seal and tier_norm == "R2":
        if seal_diff_file is not None:
            diff_text = Path(seal_diff_file).read_text(encoding="utf-8", errors="replace")
        else:
            diff_text = _git_diff_head(ws)

        if seal_t1_file is not None:
            t1_text = Path(seal_t1_file).read_text(encoding="utf-8", errors="replace")
        else:
            t1_text = f"features_ok={features_ok}; verified_count={len(verified_features)}"

        seal_res = sidechat_dispatcher.dispatch_sidechat(
            role="evaluator",
            tier="R2",
            run_id=safe_run_id,
            workspace=ws,
            state_home=home,
            snapshot_root=SNAPSHOT_ROOT,
            inference_backend=seal_backend,
            local_endpoint=seal_endpoint,
            payload={"diff": diff_text, "t1_evidence": t1_text},
            replay_response=seal_replay_response,
        )
        if seal_res.get("status") == "REJECT":
            return {
                "ok": False,
                "status": "SEAL_REJECTED",
                "tx_id": None,
                "taint_state": home_resolver.read_taint(home, safe_run_id),
                "features_ok": features_ok,
                "citations": citations_res,
                "seal": seal_res,
                "l4_commit": None,
                "decision_log_written": False,
                "exit_code": EXIT_FAILED,
            }

    # STEP 4: features.json already flipped authoritatively by Host in Step 1.

    # STEP 5: Append L2 Immutable Ledger (+ tx_index.sqlite) BEFORE Step 6 + Single-Writer decision.tsv
    current_taint = home_resolver.read_taint(home, safe_run_id)
    eff_outcome = outcome if outcome is not None else ("empty" if effective_abstained else "accepted")
    if verification_scope is not None:
        eff_scope = verification_scope
    elif effective_abstained:
        eff_scope = "abstained"
    elif features_ok is True:
        eff_scope = "verified-local"
    else:
        eff_scope = "unverified"

    sidechat_cnt = 1 if seal_res is not None else 0
    tx_id, decision_log_written, dlog_err = _record_step5_and_decision_log(
        home=home,
        safe_run_id=safe_run_id,
        current_taint=current_taint,
        summary_text=summary_text,
        metadata={
            "hook": "pre_stop",
            "features_ok": features_ok,
            "abstained": effective_abstained,
            "tier": tier_norm,
            "seal_status": seal_res.get("status") if seal_res else None,
        },
        skip_decision_log=skip_decision_log,
        tier=tier_norm,
        sidechat_count=sidechat_cnt,
        abstained=effective_abstained,
        verification_scope=eff_scope,
        outcome=eff_outcome,
        env=environ,
    )
    if dlog_err is not None:
        return {
            "ok": False,
            "status": "DECISION_LOG_FAILED",
            "reason": dlog_err["stderr"],
            "tx_id": tx_id,
            "taint_state": current_taint,
            "features_ok": features_ok,
            "citations": citations_res,
            "seal": seal_res,
            "l4_commit": None,
            "decision_log_written": False,
            "exit_code": int(dlog_err["returncode"]) or EXIT_FAILED,
        }

    # STEP 6: Idempotent staged L4 commit ONLY AFTER Step 5
    l4_commit_res: dict[str, Any] | None = None
    if memory_store.proposals_path(home, safe_run_id).is_file():
        try:
            l4_commit_res = memory_store.merge_delta(
                home,
                safe_run_id,
                current_tx_id=tx_id,
                env=environ,
            )
        except memory_store.TaintViolationError as exc:
            return {
                "ok": False,
                "status": "TAINT_VIOLATION",
                "reason": str(exc),
                "tx_id": tx_id,
                "taint_state": current_taint,
                "features_ok": features_ok,
                "citations": citations_res,
                "seal": seal_res,
                "l4_commit": None,
                "decision_log_written": decision_log_written,
                "exit_code": EXIT_TAINT_VIOLATION,
            }
        except ValueError as exc:
            return {
                "ok": False,
                "status": "L4_CONTRACT_VIOLATION",
                "reason": str(exc),
                "tx_id": tx_id,
                "taint_state": current_taint,
                "features_ok": features_ok,
                "citations": citations_res,
                "seal": seal_res,
                "l4_commit": None,
                "decision_log_written": decision_log_written,
                "exit_code": EXIT_CONTRACT,
            }

    return {
        "ok": True,
        "status": "OK",
        "tx_id": tx_id,
        "taint_state": current_taint,
        "features_ok": features_ok,
        "citations": citations_res,
        "seal": seal_res,
        "l4_commit": l4_commit_res,
        "decision_log_written": decision_log_written,
        "exit_code": EXIT_OK,
    }


def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="Muse Cipher pre_stop lifecycle hook")
    ap.add_argument("--workspace", default=".", help="Workspace directory path")
    ap.add_argument("--state-home", default=None, help="Override $STATE_HOME")
    ap.add_argument("--run-id", required=True, help="Active run_id")
    ap.add_argument("--summary", default="run completed", help="Assistant summary recorded to L2 ledger")
    ap.add_argument("--verify-features", action="store_true", help="Re-verify all features even if already passing")
    ap.add_argument("--claims-json", default=None, help="Path to JSON claims file for citation_check")
    ap.add_argument("--abstained", action="store_true", help="Verify abstention via citation_check")
    ap.add_argument("--searches", type=int, default=None, help="Targeted searches performed before abstaining")
    ap.add_argument("--min-searches-for-abstain", type=int, default=2, help="Minimum searches for abstention")
    ap.add_argument("--run-seal", action="store_true", help="Run Seal fresh-context evaluator (when tier=R2)")
    ap.add_argument("--tier", default="R1", help="Compute tier used (R0/R1/R2)")
    ap.add_argument("--seal-backend", default="replay_stub", choices=["replay_stub", "local_openai_compat"])
    ap.add_argument("--seal-endpoint", default=None, help="Loopback OpenAI-compatible endpoint for Seal")
    ap.add_argument("--seal-diff-file", default=None, help="Diff file for Seal packet")
    ap.add_argument("--seal-t1-file", default=None, help="T1 evidence file for Seal packet")
    ap.add_argument("--skip-decision-log", action="store_true", help="Skip decision.tsv write (single-writer mode)")
    ap.add_argument("--outcome", default=None, help="Override decision.tsv outcome")
    ap.add_argument("--verification-scope", default=None, help="Override decision.tsv verification_scope")
    ap.add_argument("--repo", default=None, help="Optional upstream repo path mounted /repo in sandbox")
    ap.add_argument("--no-sandbox-fallback", action="store_true", help="Disallow clean-copy fallback if bwrap fails")
    ap.add_argument("--force-fallback", action="store_true", help="Force clean-copy sandbox fallback")
    ap.add_argument("--json", action="store_true", help="Emit structured JSON output")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        result = run_pre_stop(
            workspace=args.workspace,
            state_home=args.state_home,
            run_id=args.run_id,
            summary_text=args.summary,
            verify_features=args.verify_features,
            claims_json=args.claims_json,
            abstained=args.abstained,
            searches_performed=args.searches,
            min_searches_for_abstain=args.min_searches_for_abstain,
            run_seal=args.run_seal,
            tier=args.tier,
            seal_backend=args.seal_backend,
            seal_endpoint=args.seal_endpoint,
            seal_diff_file=args.seal_diff_file,
            seal_t1_file=args.seal_t1_file,
            skip_decision_log=args.skip_decision_log,
            outcome=args.outcome,
            verification_scope=args.verification_scope,
            repo=args.repo,
            allow_sandbox_fallback=not args.no_sandbox_fallback,
            force_fallback=args.force_fallback,
        )
    except (OSError, ValueError, RuntimeError, json.JSONDecodeError) as exc:
        err = {"ok": False, "status": "ERROR", "reason": str(exc), "exit_code": EXIT_FAILED}
        if args.json:
            print(json.dumps(err, ensure_ascii=False))
        else:
            sys.stderr.write(f"ERROR: {exc}\n")
        return EXIT_FAILED

    if args.json:
        print(json.dumps(result, ensure_ascii=False))
    else:
        print(
            f"[{result['status']}] ok={result['ok']} tx_id={result.get('tx_id')} "
            f"taint={result.get('taint_state')} exit={result['exit_code']}"
        )
    return int(result["exit_code"])


if __name__ == "__main__":
    raise SystemExit(main())
