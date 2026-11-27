#!/usr/bin/env python3
"""Evidence-or-Abstain citation verifier for Muse Cipher (T4.2).

Fail-closed verification of claim evidence across:
  - `tx:<ULID>` (and bare ULIDs in `tx_ids`) via `ledger.read_tx_record()`
  - `run_log:<bucket>/<basename>[#L<line>]` or `run_log:<basename>[#L<line>]`
  - `artifact:<bucket>/<basename>[#L<line>]`
  - `file:<rel_path>[#L<line>]`

Also enforces anti-over-abstention: `abstained=True` requires at least
`min_searches_for_abstain` (default 2) targeted searches, otherwise exits 3
with `PREMATURE_ABSTENTION`.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import sys
from typing import Any

SNAPSHOT_ROOT = next(
    p
    for p in Path(__file__).resolve().parents
    if (p / "cipher" / "__init__.py").is_file() and (p / "config").is_dir()
)
if str(SNAPSHOT_ROOT) not in sys.path:
    sys.path.insert(0, str(SNAPSHOT_ROOT))

from cipher.context_state import ledger  # noqa: E402
from cipher.context_state.home_resolver import (  # noqa: E402
    TAINT_EXTERNAL,
    resolve_state_home,
)
from cipher.context_state.io_safe import validate_run_id  # noqa: E402

_LINE_FRAG_RE = re.compile(r"^L([1-9][0-9]*)$")
_VALID_BUCKETS = frozenset({"clean", "tainted"})


def _is_dotenv_name(name: str) -> bool:
    return name == ".env" or (name.startswith(".env.") and name != ".env.example")


def _has_unsafe_path_chars(raw: str) -> bool:
    return not raw or "\x00" in raw or "\\" in raw


def _is_within_dir(candidate: Path, root: Path) -> bool:
    try:
        candidate.relative_to(root)
        return True
    except ValueError:
        return False


def _split_line_fragment(ref_body: str) -> tuple[str, int | None, str | None]:
    if "#" not in ref_body:
        return ref_body, None, None
    path_part, frag = ref_body.split("#", 1)
    match = _LINE_FRAG_RE.match(frag)
    if match is None:
        return "", None, f"invalid_line_fragment:{frag}"
    return path_part, int(match.group(1)), None


def _count_file_lines(file_path: Path) -> int | None:
    try:
        text = file_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    return len(text.splitlines())


def _read_run_logs_manifest(
    state_home: Path,
    safe_run_id: str | None,
) -> tuple[str | None, list[dict[str, Any]]]:
    if safe_run_id is None:
        return None, []
    manifest_path = state_home / "runs" / safe_run_id / "run_logs_manifest.json"
    if not manifest_path.is_file() or manifest_path.is_symlink():
        return None, []
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError, json.JSONDecodeError):
        return None, []
    if not isinstance(data, dict):
        return None, []

    manifest_taint = data.get("taint_state")
    taint_str = str(manifest_taint) if isinstance(manifest_taint, str) else None
    entries: list[dict[str, Any]] = []
    for key in ("logs", "entries"):
        items = data.get(key)
        if isinstance(items, list):
            for item in items:
                if isinstance(item, dict):
                    entries.append(item)
    return taint_str, entries


def _verify_tx_source(tx_id_raw: str, *, state_home: Path) -> tuple[bool, bool, str]:
    if (
        not tx_id_raw
        or any(ch.isspace() for ch in tx_id_raw)
        or "/" in tx_id_raw
        or "\\" in tx_id_raw
        or "\x00" in tx_id_raw
        or ".." in tx_id_raw
    ):
        return False, False, "invalid_tx_id_syntax"

    try:
        record = ledger.read_tx_record(state_home, tx_id_raw)
    except (ValueError, FileNotFoundError, OSError):
        return False, False, "tx_unreadable_or_tampered"

    if record is None:
        return False, False, "tx_not_found"

    is_tainted = record.get("taint_state") == TAINT_EXTERNAL
    return True, is_tainted, "ok"


def _verify_run_log_source(
    body: str,
    *,
    workspace: Path,
    state_home: Path,
    safe_run_id: str | None,
) -> tuple[bool, bool, str]:
    path_part, line_no, frag_err = _split_line_fragment(body)
    if frag_err is not None:
        return False, False, frag_err
    if _has_unsafe_path_chars(path_part) or path_part.startswith("/") or ".." in path_part:
        return False, False, "unsafe_run_log_path"

    if "/" in path_part:
        if path_part.count("/") != 1:
            return False, False, "invalid_run_log_subpath"
        bucket_opt, basename = path_part.split("/", 1)
        if bucket_opt not in _VALID_BUCKETS:
            return False, False, f"invalid_run_log_bucket:{bucket_opt}"
        buckets_to_check: tuple[str, ...] = (bucket_opt,)
    else:
        bucket_opt = None
        basename = path_part
        buckets_to_check = ("clean", "tainted")

    if not basename or basename in {".", ".."}:
        return False, False, "invalid_run_log_basename"

    ws_real = workspace.resolve()
    run_logs_root = ws_real / ".tmp" / "run_logs"

    disk_match: tuple[str, Path] | None = None
    for cand_bucket in buckets_to_check:
        bucket_dir_raw = run_logs_root / cand_bucket
        cand_raw = bucket_dir_raw / basename
        if cand_raw.is_symlink():
            return False, False, "run_log_symlink_forbidden"
        if not bucket_dir_raw.is_dir():
            continue
        bucket_dir_real = bucket_dir_raw.resolve()
        if cand_raw.exists():
            cand_real = cand_raw.resolve()
            if (
                cand_real.is_file()
                and cand_real != bucket_dir_real
                and _is_within_dir(cand_real, bucket_dir_real)
            ):
                disk_match = (cand_bucket, cand_real)
                break

    manifest_taint, manifest_entries = _read_run_logs_manifest(state_home, safe_run_id)
    matching_entries = [
        entry
        for entry in manifest_entries
        if entry.get("basename") == basename
        and (bucket_opt is None or entry.get("bucket") == bucket_opt)
    ]

    if disk_match is not None:
        disk_bucket, disk_path = disk_match
        if line_no is not None:
            total_lines = _count_file_lines(disk_path)
            if total_lines is None or not (1 <= line_no <= total_lines):
                return False, False, f"line_out_of_range:{line_no}"

        is_tainted = disk_bucket == "tainted"
        if any(
            entry.get("taint_state") == TAINT_EXTERNAL or entry.get("bucket") == "tainted"
            for entry in matching_entries
        ):
            is_tainted = True
        if matching_entries and manifest_taint == TAINT_EXTERNAL:
            is_tainted = True
        try:
            with disk_path.open("rb") as fh:
                first_line = fh.readline(256)
            if b"tainted_external" in first_line:
                is_tainted = True
        except OSError:
            pass
        return True, is_tainted, "ok"

    if matching_entries:
        if line_no is not None:
            return False, False, "run_log_missing_for_line_check"
        is_tainted = manifest_taint == TAINT_EXTERNAL or any(
            entry.get("taint_state") == TAINT_EXTERNAL or entry.get("bucket") == "tainted"
            for entry in matching_entries
        )
        return True, is_tainted, "ok_manifest"

    return False, False, "run_log_not_found"


def _verify_artifact_source(body: str, *, workspace: Path) -> tuple[bool, bool, str]:
    path_part, line_no, frag_err = _split_line_fragment(body)
    if frag_err is not None:
        return False, False, frag_err
    if (
        _has_unsafe_path_chars(path_part)
        or path_part.startswith("/")
        or ".." in path_part
        or path_part.count("/") != 1
    ):
        return False, False, "invalid_artifact_path"

    bucket, basename = path_part.split("/", 1)
    if bucket not in _VALID_BUCKETS or not basename or basename in {".", ".."}:
        return False, False, "invalid_artifact_bucket_or_basename"

    ws_real = workspace.resolve()
    bucket_dir_raw = ws_real / ".muse-cipher" / "artifacts" / bucket
    if not bucket_dir_raw.is_dir():
        return False, False, "artifact_not_found"

    cand_raw = bucket_dir_raw / basename
    if cand_raw.is_symlink():
        return False, False, "artifact_symlink_forbidden"

    bucket_dir_real = bucket_dir_raw.resolve()
    cand_real = cand_raw.resolve()
    if (
        not cand_real.is_file()
        or cand_real == bucket_dir_real
        or not _is_within_dir(cand_real, bucket_dir_real)
    ):
        return False, False, "artifact_not_found"

    if line_no is not None:
        total_lines = _count_file_lines(cand_real)
        if total_lines is None or not (1 <= line_no <= total_lines):
            return False, False, f"line_out_of_range:{line_no}"

    return True, bucket == "tainted", "ok"


def _verify_file_source(
    body: str,
    *,
    workspace: Path,
    state_home: Path,
) -> tuple[bool, bool, str]:
    path_part, line_no, frag_err = _split_line_fragment(body)
    if frag_err is not None:
        return False, False, frag_err
    if (
        _has_unsafe_path_chars(path_part)
        or path_part.startswith("/")
        or path_part.startswith("~")
    ):
        return False, False, "unsafe_file_path"

    clean_rel = path_part
    while clean_rel.startswith("./"):
        clean_rel = clean_rel[2:]
    if not clean_rel:
        return False, False, "empty_file_path"

    segments = clean_rel.split("/")
    if any(seg in {"", ".", ".."} for seg in segments):
        return False, False, "invalid_file_path_traversal"
    if any(_is_dotenv_name(seg) for seg in segments):
        return False, False, "dotenv_forbidden"

    ws_real = workspace.resolve()
    state_real = Path(os.path.expanduser(str(state_home))).resolve()
    default_home_real = (Path.home() / ".muse-rsi").resolve()
    candidate = (ws_real / clean_rel).resolve()

    if candidate == ws_real or not _is_within_dir(candidate, ws_real):
        return False, False, "workspace_escape_forbidden"
    if _is_within_dir(candidate, state_real) or _is_within_dir(candidate, default_home_real):
        return False, False, "state_home_forbidden"
    if _is_dotenv_name(candidate.name):
        return False, False, "dotenv_forbidden"
    if not candidate.is_file():
        return False, False, "file_not_found"

    if line_no is not None:
        total_lines = _count_file_lines(candidate)
        if total_lines is None or not (1 <= line_no <= total_lines):
            return False, False, f"line_out_of_range:{line_no}"

    rel_posix = candidate.relative_to(ws_real).as_posix()
    is_tainted = (
        rel_posix.startswith(".tmp/run_logs/tainted/")
        or rel_posix.startswith(".muse-cipher/artifacts/tainted/")
    )
    return True, is_tainted, "ok"


def verify_source_id(
    source_id: str,
    *,
    workspace: Path,
    state_home: Path,
    safe_run_id: str | None = None,
) -> tuple[bool, bool, str]:
    """Verify a single `source_id` (`tx:`, `run_log:`, `artifact:`, or `file:`)."""
    if not isinstance(source_id, str) or not source_id.strip():
        return False, False, "empty_source_id"
    if source_id != source_id.strip():
        return False, False, "whitespace_padded_source_id"

    if source_id.startswith("tx:"):
        return _verify_tx_source(source_id[3:], state_home=state_home)
    if source_id.startswith("run_log:"):
        return _verify_run_log_source(
            source_id[8:],
            workspace=workspace,
            state_home=state_home,
            safe_run_id=safe_run_id,
        )
    if source_id.startswith("artifact:"):
        return _verify_artifact_source(source_id[9:], workspace=workspace)
    if source_id.startswith("file:"):
        return _verify_file_source(
            source_id[5:],
            workspace=workspace,
            state_home=state_home,
        )
    return False, False, "unsupported_source_id_prefix"


def _extract_claim_sources(claim_obj: dict[str, Any]) -> tuple[list[str], str | None]:
    raw_sources = claim_obj.get("source_ids")
    raw_tx_ids = claim_obj.get("tx_ids")

    if raw_sources is not None and not isinstance(raw_sources, list):
        return [], "source_ids_must_be_list"
    if raw_tx_ids is not None and not isinstance(raw_tx_ids, list):
        return [], "tx_ids_must_be_list"

    combined: list[str] = []
    if isinstance(raw_sources, list):
        for item in raw_sources:
            if not isinstance(item, str):
                return [], "source_id_must_be_str"
            combined.append(item)

    if isinstance(raw_tx_ids, list):
        for item in raw_tx_ids:
            if not isinstance(item, str):
                return [], "tx_id_must_be_str"
            norm = item if item.startswith("tx:") else f"tx:{item}"
            combined.append(norm)

    if not combined:
        return [], "missing_source_ids"
    return combined, None


def verify_citations(
    *,
    claims: list[dict[str, Any]],
    workspace: Path | str,
    state_home: Path | str,
    run_id: str | None = None,
    abstained: bool = False,
    searches_performed: int = 0,
    min_searches_for_abstain: int = 2,
) -> dict[str, Any]:
    """Verify claim citations fail-closed or enforce anti-over-abstention rules."""
    ws = Path(workspace)
    sh = Path(state_home)
    safe_run_id = validate_run_id(run_id) if run_id is not None else None

    if isinstance(searches_performed, bool) or not isinstance(searches_performed, int):
        searches_val = -1
    else:
        searches_val = searches_performed

    if isinstance(min_searches_for_abstain, bool) or not isinstance(min_searches_for_abstain, int):
        min_searches_val = 2
    else:
        min_searches_val = min_searches_for_abstain

    if abstained:
        if searches_val < min_searches_val:
            return {
                "ok": False,
                "status": "PREMATURE_ABSTENTION",
                "exit_code": 3,
                "abstained": True,
                "searches_performed": searches_val,
                "min_searches_for_abstain": min_searches_val,
                "claims_checked": 0,
                "verified_source_ids": [],
                "invalid_claims": [],
                "invalid_source_ids": [],
                "tainted_source_ids": [],
                "any_tainted": False,
                "reason": (
                    f"Abstention requires >= {min_searches_val} targeted searches; "
                    f"got {searches_val}"
                ),
            }
        return {
            "ok": True,
            "status": "ABSTAINED_VERIFIED",
            "exit_code": 0,
            "abstained": True,
            "searches_performed": searches_val,
            "min_searches_for_abstain": min_searches_val,
            "claims_checked": 0,
            "verified_source_ids": [],
            "invalid_claims": [],
            "invalid_source_ids": [],
            "tainted_source_ids": [],
            "any_tainted": False,
            "reason": "abstained_after_sufficient_searches",
        }

    if not isinstance(claims, list) or not claims:
        return {
            "ok": False,
            "status": "NO_CLAIMS_OR_EVIDENCE",
            "exit_code": 1,
            "abstained": False,
            "searches_performed": searches_val,
            "min_searches_for_abstain": min_searches_val,
            "claims_checked": 0,
            "verified_source_ids": [],
            "invalid_claims": [],
            "invalid_source_ids": [],
            "tainted_source_ids": [],
            "any_tainted": False,
            "reason": "no_claims_or_evidence_provided",
        }

    verified_sources: list[str] = []
    verified_seen: set[str] = set()
    invalid_sources: list[str] = []
    invalid_seen: set[str] = set()
    tainted_sources: list[str] = []
    tainted_seen: set[str] = set()
    invalid_claims: list[dict[str, Any]] = []

    for idx, claim_obj in enumerate(claims):
        if not isinstance(claim_obj, dict):
            invalid_claims.append(
                {"index": idx, "reason": "claim_must_be_dict", "invalid_source_ids": []}
            )
            continue

        claim_text = claim_obj.get("claim")
        if not isinstance(claim_text, str) or not claim_text.strip():
            claim_text = claim_obj.get("text")
        if not isinstance(claim_text, str) or not claim_text.strip():
            invalid_claims.append(
                {"index": idx, "reason": "missing_claim_text", "invalid_source_ids": []}
            )
            continue

        source_list, extract_err = _extract_claim_sources(claim_obj)
        if extract_err is not None:
            invalid_claims.append(
                {
                    "index": idx,
                    "claim": claim_text,
                    "reason": extract_err,
                    "invalid_source_ids": [],
                }
            )
            continue

        claim_invalid_sources: list[str] = []
        claim_failure_reasons: list[str] = []
        for src_id in source_list:
            ok, is_tainted, reason = verify_source_id(
                src_id,
                workspace=ws,
                state_home=sh,
                safe_run_id=safe_run_id,
            )
            if ok:
                if src_id not in verified_seen:
                    verified_seen.add(src_id)
                    verified_sources.append(src_id)
                if is_tainted and src_id not in tainted_seen:
                    tainted_seen.add(src_id)
                    tainted_sources.append(src_id)
            else:
                claim_invalid_sources.append(src_id)
                claim_failure_reasons.append(f"{src_id}:{reason}")
                if src_id not in invalid_seen:
                    invalid_seen.add(src_id)
                    invalid_sources.append(src_id)

        if claim_invalid_sources:
            invalid_claims.append(
                {
                    "index": idx,
                    "claim": claim_text,
                    "reason": "; ".join(claim_failure_reasons),
                    "invalid_source_ids": claim_invalid_sources,
                }
            )

    if invalid_claims or invalid_sources:
        return {
            "ok": False,
            "status": "CITATION_FAILED",
            "exit_code": 1,
            "abstained": False,
            "searches_performed": searches_val,
            "min_searches_for_abstain": min_searches_val,
            "claims_checked": len(claims),
            "verified_source_ids": verified_sources,
            "invalid_claims": invalid_claims,
            "invalid_source_ids": invalid_sources,
            "tainted_source_ids": tainted_sources,
            "any_tainted": bool(tainted_sources),
            "reason": f"{len(invalid_claims)} claim(s) failed citation verification",
        }

    return {
        "ok": True,
        "status": "VERIFIED",
        "exit_code": 0,
        "abstained": False,
        "searches_performed": searches_val,
        "min_searches_for_abstain": min_searches_val,
        "claims_checked": len(claims),
        "verified_source_ids": verified_sources,
        "invalid_claims": [],
        "invalid_source_ids": [],
        "tainted_source_ids": tainted_sources,
        "any_tainted": bool(tainted_sources),
        "reason": "all_claims_verified",
    }


def _load_claims_payload(
    claims_json: Path,
) -> tuple[list[dict[str, Any]], bool, int]:
    raw = json.loads(claims_json.read_text(encoding="utf-8"))
    if isinstance(raw, list):
        return raw, False, 0
    if isinstance(raw, dict):
        claims = raw.get("claims", [])
        abstained = bool(raw.get("abstained", False))
        searches = raw.get("searches_performed", 0)
        if not isinstance(claims, list):
            raise ValueError("'claims' must be a JSON list")
        if isinstance(searches, bool) or not isinstance(searches, int):
            raise ValueError("'searches_performed' must be an int")
        return claims, abstained, searches
    raise ValueError("claims JSON must be a list or an object with 'claims'")


def _main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Muse Cipher Evidence-or-Abstain citation verifier"
    )
    parser.add_argument("--claims-json", default=None, help="Path to JSON claims file")
    parser.add_argument("--workspace", required=True, help="Path to workspace root")
    parser.add_argument("--state-home", default=None, help="Path to STATE_HOME")
    parser.add_argument("--run-id", default=None, help="Optional run_id for manifest lookup")
    parser.add_argument("--abstained", action="store_true", help="Verify abstention path")
    parser.add_argument(
        "--searches",
        type=int,
        default=None,
        help="Number of targeted searches performed before abstaining",
    )
    parser.add_argument(
        "--min-searches-for-abstain",
        type=int,
        default=2,
        help="Minimum targeted searches required before abstaining (default: 2)",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args(argv)

    state_home = (
        Path(args.state_home).expanduser() if args.state_home else resolve_state_home()
    )
    workspace = Path(args.workspace)

    claims: list[dict[str, Any]] = []
    json_abstained = False
    json_searches = 0

    if args.claims_json is not None:
        cpath = Path(args.claims_json)
        try:
            claims, json_abstained, json_searches = _load_claims_payload(cpath)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            err_payload = {
                "ok": False,
                "status": "INVALID_CLAIMS_INPUT",
                "exit_code": 1,
                "reason": str(exc),
            }
            if args.json:
                print(json.dumps(err_payload, ensure_ascii=False))
            else:
                sys.stderr.write(f"ERROR: {exc}\n")
            return 1

    abstained = bool(args.abstained or json_abstained)
    searches = args.searches if args.searches is not None else json_searches

    try:
        result = verify_citations(
            claims=claims,
            workspace=workspace,
            state_home=state_home,
            run_id=args.run_id,
            abstained=abstained,
            searches_performed=searches,
            min_searches_for_abstain=args.min_searches_for_abstain,
        )
    except ValueError as exc:
        err_payload = {
            "ok": False,
            "status": "INVALID_ARGUMENTS",
            "exit_code": 1,
            "reason": str(exc),
        }
        if args.json:
            print(json.dumps(err_payload, ensure_ascii=False))
        else:
            sys.stderr.write(f"ERROR: {exc}\n")
        return 1

    if args.json:
        print(json.dumps(result, ensure_ascii=False))
    else:
        print(
            f"[{result['status']}] ok={result['ok']} "
            f"claims={result['claims_checked']} any_tainted={result['any_tainted']} "
            f"reason={result['reason']}"
        )
    return int(result["exit_code"])


if __name__ == "__main__":
    raise SystemExit(_main())
