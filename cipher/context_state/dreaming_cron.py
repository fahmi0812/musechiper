"""Deterministic L4 Housekeeping (`dreaming_cron.py`) for Muse Cipher.

100% deterministic Python (0 LLM writes):
1. Reconciles L2 `.jsonl` tail -> `tx_index.sqlite` / `tx_fts` and validates
   `source_tx_id` across `facts.jsonl`, `rules.jsonl`, and `sim.jsonl`.
2. Checks `ref_files` ONLY for entries whose `workspace_root` matches one of the
   provided `--workspace` paths (preventing false cross-repo `stale` flags),
   marks missing/hash-changed or aged (> `max_age_days`) entries `stale`, and
   archives entries with `harmful_count >= 3` or invalid/tainted `source_tx_id`.
3. Archives L2 monthly ledgers older than `archive_ledger_days` (default 90)
   to `.jsonl.gz` and cleans `.log` files older than `clean_logs_days`
   (default 14) inside `<ws>/.tmp/run_logs/{clean,tainted}/`.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import sys
from typing import Any, Sequence

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from cipher.context_state import ledger, memory_store
from cipher.context_state.home_resolver import TAINT_CLEAN, resolve_state_home
from cipher.context_state.io_safe import atomic_write_text, sidecar_lock


def _normalize_utc_now(now: datetime.datetime | None = None) -> datetime.datetime:
    if now is None:
        return datetime.datetime.now(datetime.timezone.utc)
    if now.tzinfo is None:
        return now.replace(tzinfo=datetime.timezone.utc)
    return now.astimezone(datetime.timezone.utc)


def _utc_iso(dt: datetime.datetime) -> str:
    return dt.isoformat(timespec="seconds").replace("+00:00", "Z")


def _parse_utc_iso(raw: str) -> datetime.datetime | None:
    norm = raw.strip()
    if not norm:
        return None
    if norm.endswith("Z"):
        norm = norm[:-1] + "+00:00"
    try:
        dt = datetime.datetime.fromisoformat(norm)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=datetime.timezone.utc)
    return dt.astimezone(datetime.timezone.utc)


def _norm_workspace(path_val: str | Path) -> str:
    return os.path.realpath(os.path.expanduser(str(path_val)))


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _is_entry_stale_for_workspaces(
    entry: dict[str, Any],
    *,
    normalized_workspaces: set[str],
    max_age_days: int,
    now_utc: datetime.datetime,
) -> bool:
    ref_files = entry.get("ref_files", [])
    if isinstance(ref_files, list):
        for ref in ref_files:
            if not isinstance(ref, dict):
                continue
            raw_ws_root = ref.get("workspace_root")
            if not isinstance(raw_ws_root, str) or not raw_ws_root.strip():
                continue
            norm_ref_ws = _norm_workspace(raw_ws_root)
            if norm_ref_ws not in normalized_workspaces:
                continue

            rel_path = ref.get("path")
            expected_sha = ref.get("sha256")
            if not isinstance(rel_path, str) or not rel_path.strip():
                return True
            if not isinstance(expected_sha, str) or not expected_sha.strip():
                return True

            candidate = Path(norm_ref_ws) / rel_path
            resolved_candidate = os.path.realpath(str(candidate))
            if not (
                resolved_candidate == norm_ref_ws
                or resolved_candidate.startswith(norm_ref_ws + os.sep)
            ):
                return True

            cand_path = Path(resolved_candidate)
            if not cand_path.is_file():
                return True
            try:
                actual_sha = _sha256_file(cand_path)
            except OSError:
                return True
            if actual_sha != expected_sha:
                return True

    valid_at_raw = entry.get("valid_at")
    if isinstance(valid_at_raw, str) and valid_at_raw.strip():
        valid_dt = _parse_utc_iso(valid_at_raw)
        if valid_dt is not None and (now_utc - valid_dt) > datetime.timedelta(days=max_age_days):
            return True

    return False


def _clean_old_run_logs(
    normalized_workspaces: set[str],
    *,
    clean_logs_days: int,
    now_utc: datetime.datetime,
) -> list[str]:
    cutoff_ts = (now_utc - datetime.timedelta(days=clean_logs_days)).timestamp()
    removed: list[str] = []

    for ws_norm in sorted(normalized_workspaces):
        ws_path = Path(ws_norm)
        for bucket in ("clean", "tainted"):
            log_dir = ws_path / ".tmp" / "run_logs" / bucket
            if log_dir.is_symlink() or not log_dir.is_dir():
                continue
            for child in sorted(log_dir.iterdir()):
                if child.is_symlink() or not child.is_file():
                    continue
                if child.suffix != ".log":
                    continue
                try:
                    st = child.stat()
                except OSError:
                    continue
                if st.st_mtime < cutoff_ts:
                    try:
                        child.unlink()
                        removed.append(str(child))
                    except OSError:
                        continue
    return removed


def run_dreaming(
    *,
    state_home: str | Path,
    workspaces: Sequence[str | Path],
    max_age_days: int = 180,
    archive_ledger_days: int = 90,
    clean_logs_days: int = 14,
    now: datetime.datetime | None = None,
) -> dict[str, Any]:
    """Run deterministic L4 validation/staleness housekeeping, L2 archiving, and log cleanup."""
    if max_age_days < 0 or archive_ledger_days < 0 or clean_logs_days < 0:
        raise ValueError("Age thresholds (max_age_days, archive_ledger_days, clean_logs_days) must be >= 0")

    home_path = Path(state_home)
    now_utc = _normalize_utc_now(now)
    now_iso = _utc_iso(now_utc)
    normalized_workspaces = {_norm_workspace(w) for w in workspaces}

    # 1. Reconcile L2 tail .jsonl -> tx_index.sqlite / tx_fts and remove valid orphans.
    reconciled = ledger.reconcile_ledger(home_path)

    checked_entries = 0
    marked_stale = 0
    archived_entries = 0

    # 2. Validate L2 source_tx_id, harmful_count, ref_files (workspace_root matched), and age.
    for store_name in memory_store.VALID_STORES:
        target_file = memory_store.store_path(home_path, store_name)
        if not target_file.exists() and not target_file.is_symlink():
            continue

        with sidecar_lock(target_file) as lock_path:
            entries = memory_store._read_jsonl_entries_unlocked(target_file)
            modified = False

            for entry in entries:
                checked_entries += 1
                if entry.get("status") == "archived":
                    continue

                source_tx_id = entry.get("source_tx_id")
                tx_rec: dict[str, Any] | None = None
                if isinstance(source_tx_id, str) and source_tx_id.strip():
                    try:
                        tx_rec = ledger.read_tx_record(home_path, source_tx_id.strip())
                    except FileNotFoundError:
                        tx_rec = None

                if tx_rec is None or tx_rec.get("taint_state") != TAINT_CLEAN:
                    entry["status"] = "archived"
                    entry["invalid_at"] = now_iso
                    archived_entries += 1
                    modified = True
                    continue

                harmful_val = entry.get("harmful_count", 0)
                if type(harmful_val) is int and harmful_val >= 3:
                    entry["status"] = "archived"
                    entry["invalid_at"] = now_iso
                    archived_entries += 1
                    modified = True
                    continue

                if entry.get("status") != "stale" and _is_entry_stale_for_workspaces(
                    entry,
                    normalized_workspaces=normalized_workspaces,
                    max_age_days=max_age_days,
                    now_utc=now_utc,
                ):
                    entry["status"] = "stale"
                    marked_stale += 1
                    modified = True

            if modified:
                serialized = "".join(json.dumps(item, ensure_ascii=False) + "\n" for item in entries)
                atomic_write_text(target_file, serialized, mode=0o600, lock_path=lock_path)

    # 3. Compress L2 monthly ledgers older than archive_ledger_days & clean old .log files.
    archived_ledgers = ledger.archive_old_months(
        home_path,
        older_than_days=archive_ledger_days,
        now=now_utc,
    )
    cleaned_logs = _clean_old_run_logs(
        normalized_workspaces,
        clean_logs_days=clean_logs_days,
        now_utc=now_utc,
    )

    return {
        "reconciled": reconciled,
        "checked_entries": checked_entries,
        "marked_stale": marked_stale,
        "archived_entries": archived_entries,
        "archived_ledgers": [str(p) for p in archived_ledgers],
        "cleaned_logs": cleaned_logs,
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cipher.context_state.dreaming_cron",
        description="Deterministic Muse Cipher L4 housekeeping & L2 archival",
    )
    parser.add_argument(
        "--workspace",
        action="append",
        required=True,
        dest="workspaces",
        help="Workspace root to validate ref_files and clean run logs (repeatable)",
    )
    parser.add_argument("--state-home", default=None, help="Override $STATE_HOME")
    parser.add_argument("--max-age-days", type=int, default=180, help="Staleness threshold in days")
    parser.add_argument(
        "--archive-ledger-days",
        type=int,
        default=90,
        help="Archive monthly L2 ledgers older than N days",
    )
    parser.add_argument(
        "--clean-logs-days",
        type=int,
        default=14,
        help="Delete .tmp/run_logs/{clean,tainted}/*.log older than N days",
    )
    parser.add_argument("--json", action="store_true", help="Emit compact JSON output")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    state_home = (
        Path(args.state_home).expanduser() if args.state_home else resolve_state_home()
    )
    try:
        report = run_dreaming(
            state_home=state_home,
            workspaces=[Path(w) for w in args.workspaces],
            max_age_days=args.max_age_days,
            archive_ledger_days=args.archive_ledger_days,
            clean_logs_days=args.clean_logs_days,
        )
    except ValueError as exc:
        sys.stderr.write(f"ERROR: {exc}\n")
        return 2

    if args.json:
        print(json.dumps(report, ensure_ascii=False))
    else:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
