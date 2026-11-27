"""L4 Curated Memory store (`$STATE_HOME/memory/{facts,rules,sim}.jsonl`) for Muse Cipher.

Implements physically separated MemGuard stores:
- `facts.jsonl` (max 200 active entries)
- `rules.jsonl` (max 200 active entries)
- `sim.jsonl`   (max 100 active entries)

Enforces:
- Staged proposal buffering (`$STATE_HOME/runs/<run_id>/l4_proposals.jsonl`)
- Idempotent crash-safe host commit (`$STATE_HOME/runs/<run_id>/l4_committed.json`)
- 4 fail-closed commit rules (`entry_id == payload["id"]`, consistent resolved
  `source_tx_id`, `type(delta) is int and delta == 1`, and Sticky Taint + L2 check)
- Sticky Taint Guard (`exit 12` / `TaintViolationError`) across all 3 stores with
  transparent `FileNotFoundError` fallback to `.jsonl.gz` via `ledger.read_tx_record()`
- Recursive secret/PII scrubbing (`scrubber.scrub_obj`) and atomic `0o600` writes
"""

from __future__ import annotations

import argparse
import copy
import datetime
import json
import os
from pathlib import Path
import sys
from typing import Any, Mapping

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from cipher.action_interface import scrubber
from cipher.context_state import home_resolver, ledger
from cipher.context_state.home_resolver import TAINT_CLEAN, resolve_state_home
from cipher.context_state.io_safe import (
    append_jsonl_locked,
    atomic_write_json,
    atomic_write_text,
    run_state_lock,
    sidecar_lock,
    validate_run_id,
)

TAINT_EXIT_CODE = 12
CONTRACT_EXIT_CODE = 2
CURRENT_RUN_TX_PLACEHOLDER = "$CURRENT_RUN_TX"

STORE_LIMITS: dict[str, int] = {
    "facts": 200,
    "rules": 200,
    "sim": 100,
}

STORE_FILENAMES: dict[str, str] = {
    "facts": "facts.jsonl",
    "rules": "rules.jsonl",
    "sim": "sim.jsonl",
}

VALID_STORES: tuple[str, ...] = ("facts", "rules", "sim")
VALID_OPS: tuple[str, ...] = ("add", "deprecate", "bump_helpful", "bump_harmful")
VALID_STATUSES: frozenset[str] = frozenset({"active", "stale", "archived"})


class TaintViolationError(PermissionError):
    """Raised when L4 memory mutation is attempted from a tainted or unverified context."""

    exit_code: int = TAINT_EXIT_CODE


def _utc_now_iso(now: datetime.datetime | None = None) -> str:
    if now is None:
        dt = datetime.datetime.now(datetime.timezone.utc)
    elif now.tzinfo is None:
        dt = now.replace(tzinfo=datetime.timezone.utc)
    else:
        dt = now.astimezone(datetime.timezone.utc)
    return dt.isoformat(timespec="seconds").replace("+00:00", "Z")


def memory_dir(state_home: str | Path) -> Path:
    """Return `$STATE_HOME/memory`."""
    return Path(state_home) / "memory"


def store_path(state_home: str | Path, target_store: str) -> Path:
    """Return the physical JSONL file path for `target_store` (`facts`, `rules`, or `sim`)."""
    if target_store not in STORE_FILENAMES:
        raise ValueError(f"Invalid target_store {target_store!r}; expected one of {VALID_STORES}")
    return memory_dir(state_home) / STORE_FILENAMES[target_store]


def proposals_path(state_home: str | Path, run_id: str) -> Path:
    """Return `$STATE_HOME/runs/<run_id>/l4_proposals.jsonl`."""
    safe_run_id = validate_run_id(run_id)
    return Path(state_home) / "runs" / safe_run_id / "l4_proposals.jsonl"


def committed_path(state_home: str | Path, run_id: str) -> Path:
    """Return `$STATE_HOME/runs/<run_id>/l4_committed.json`."""
    safe_run_id = validate_run_id(run_id)
    return Path(state_home) / "runs" / safe_run_id / "l4_committed.json"


def _ensure_memory_dir(state_home: str | Path) -> Path:
    mdir = memory_dir(state_home)
    mdir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(mdir, 0o700)
    except OSError:
        pass
    return mdir


def _validate_delta_one(delta: Any, label: str = "delta") -> None:
    if not (type(delta) is int and delta == 1):
        raise ValueError(f"{label} must be exact int 1 (got {delta!r} of type {type(delta).__name__})")


def _validate_ref_files(ref_files: Any) -> list[dict[str, str]]:
    if not isinstance(ref_files, list):
        raise ValueError("payload.ref_files must be a list")
    validated: list[dict[str, str]] = []
    for idx, item in enumerate(ref_files):
        if not isinstance(item, dict):
            raise ValueError(f"payload.ref_files[{idx}] must be an object")
        ws_root = item.get("workspace_root")
        rel_path = item.get("path")
        sha = item.get("sha256")
        if not isinstance(ws_root, str) or not ws_root.strip():
            raise ValueError(f"payload.ref_files[{idx}].workspace_root must be a non-empty string")
        if not isinstance(rel_path, str) or not rel_path.strip():
            raise ValueError(f"payload.ref_files[{idx}].path must be a non-empty string")
        if not isinstance(sha, str) or not sha.strip():
            raise ValueError(f"payload.ref_files[{idx}].sha256 must be a non-empty string")
        validated.append(
            {
                "workspace_root": ws_root,
                "path": rel_path,
                "sha256": sha,
            }
        )
    return validated


def _read_jsonl_entries_unlocked(path: Path) -> list[dict[str, Any]]:
    if path.is_symlink():
        raise ValueError(f"Refusing to read symlinked L4 store file: {path}")
    if not path.is_file():
        return []
    entries: list[dict[str, Any]] = []
    text = path.read_text(encoding="utf-8")
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{path.name}:{line_no} invalid JSON") from exc
        if not isinstance(obj, dict):
            raise ValueError(f"{path.name}:{line_no} must be a JSON object")
        entries.append(obj)
    return entries


def read_store_entries(state_home: str | Path, target_store: str) -> list[dict[str, Any]]:
    """Read all entries from `$STATE_HOME/memory/<target_store>.jsonl` under its sidecar lock."""
    target = store_path(state_home, target_store)
    with sidecar_lock(target):
        return _read_jsonl_entries_unlocked(target)


def stage_proposal(
    state_home: str | Path,
    run_id: str,
    *,
    target_store: str,
    op: str,
    entry_id: str,
    source_tx_id: str | None,
    payload: Mapping[str, Any],
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Validate, scrub, and atomically append a staged L4 delta proposal under `run_state_lock`."""
    safe_run_id = validate_run_id(run_id)
    if target_store not in VALID_STORES:
        raise ValueError(f"Invalid target_store {target_store!r}; expected one of {VALID_STORES}")
    if op not in VALID_OPS:
        raise ValueError(f"Invalid op {op!r}; expected one of {VALID_OPS}")
    if not isinstance(entry_id, str) or not entry_id.strip():
        raise ValueError(f"entry_id must be a non-empty string, got {entry_id!r}")
    if not isinstance(payload, Mapping):
        raise ValueError("payload must be a mapping/dict")
    if payload.get("id") != entry_id:
        raise ValueError(
            f"entry_id ({entry_id!r}) must match payload['id'] ({payload.get('id')!r})"
        )
    if source_tx_id is not None and (not isinstance(source_tx_id, str) or not source_tx_id.strip()):
        raise ValueError(f"source_tx_id must be a non-empty string or None, got {source_tx_id!r}")
    if op in ("bump_helpful", "bump_harmful"):
        _validate_delta_one(payload.get("delta"), "payload.delta")

    envelope = {
        "schema_version": 1,
        "target_store": target_store,
        "op": op,
        "entry_id": entry_id,
        "source_tx_id": source_tx_id,
        "payload": copy.deepcopy(dict(payload)),
    }
    scrubbed_envelope = scrubber.scrub_obj(envelope, env=env)
    if not isinstance(scrubbed_envelope, dict):
        raise ValueError("Scrubbed proposal envelope must be a dict")

    home_path = Path(state_home)
    prop_file = proposals_path(home_path, safe_run_id)
    if prop_file.is_symlink():
        raise ValueError(f"Refusing to write symlinked l4_proposals.jsonl: {prop_file}")

    with run_state_lock(home_path, safe_run_id) as lock_path:
        append_jsonl_locked(prop_file, scrubbed_envelope, mode=0o600, lock_path=lock_path)

    return scrubbed_envelope


def _resolve_tx_id(raw_tx_id: Any, current_tx_id: str, label: str) -> str:
    if raw_tx_id is None or raw_tx_id == CURRENT_RUN_TX_PLACEHOLDER:
        return current_tx_id
    if not isinstance(raw_tx_id, str) or not raw_tx_id.strip():
        raise ValueError(f"{label} must be a non-empty string, '$CURRENT_RUN_TX', or null")
    return raw_tx_id.strip()


def _load_committed_state(comm_file: Path, run_id: str) -> tuple[list[dict[str, Any]], set[tuple[str, str, str]]]:
    if comm_file.is_symlink():
        raise ValueError(f"Refusing to read symlinked l4_committed.json: {comm_file}")
    if not comm_file.is_file():
        return [], set()
    try:
        raw = json.loads(comm_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Corrupt l4_committed.json at {comm_file}") from exc
    if not isinstance(raw, dict):
        raise ValueError(f"l4_committed.json at {comm_file} must be a JSON object")
    items = raw.get("committed", [])
    if not isinstance(items, list):
        raise ValueError(f"l4_committed.json['committed'] at {comm_file} must be a list")

    records: list[dict[str, Any]] = []
    keys: set[tuple[str, str, str]] = set()
    for item in items:
        if not isinstance(item, dict):
            continue
        eid = item.get("entry_id")
        op = item.get("op")
        tx_id = item.get("tx_id")
        if isinstance(eid, str) and isinstance(op, str) and isinstance(tx_id, str):
            records.append(dict(item))
            keys.add((eid, op, tx_id))
    return records, keys


def _save_committed_state(
    comm_file: Path,
    *,
    run_id: str,
    current_tx_id: str,
    records: list[dict[str, Any]],
    lock_path: Path,
    now_iso: str,
) -> None:
    doc = {
        "schema_version": 1,
        "run_id": run_id,
        "current_tx_id": current_tx_id,
        "committed": records,
        "updated_at": now_iso,
    }
    atomic_write_json(comm_file, doc, mode=0o600, lock_path=lock_path)


def _apply_delta_to_store(
    home_path: Path,
    *,
    target_store: str,
    op: str,
    entry_id: str,
    resolved_tx_id: str,
    payload: dict[str, Any],
    now_iso: str,
    env: Mapping[str, str] | None,
) -> None:
    _ensure_memory_dir(home_path)
    target_file = store_path(home_path, target_store)
    max_active = STORE_LIMITS[target_store]

    with sidecar_lock(target_file) as store_lock:
        if target_file.is_symlink():
            raise ValueError(f"Refusing to write symlinked L4 store file: {target_file}")
        entries = _read_jsonl_entries_unlocked(target_file)
        idx_by_id = {
            item.get("id"): idx
            for idx, item in enumerate(entries)
            if isinstance(item.get("id"), str)
        }

        if op == "add":
            new_entry = copy.deepcopy(payload)
            new_entry["id"] = entry_id
            new_entry["source_tx_id"] = resolved_tx_id
            new_entry["taint_state"] = TAINT_CLEAN
            new_entry.setdefault("status", "active")
            new_entry.setdefault("helpful_count", 0)
            new_entry.setdefault("harmful_count", 0)
            new_entry.setdefault("valid_at", now_iso)
            new_entry.setdefault("invalid_at", None)

            if new_entry["status"] not in VALID_STATUSES:
                raise ValueError(f"Invalid status {new_entry['status']!r} in add payload")
            if not (type(new_entry["helpful_count"]) is int and new_entry["helpful_count"] >= 0):
                raise ValueError("helpful_count must be a non-negative int")
            if not (type(new_entry["harmful_count"]) is int and new_entry["harmful_count"] >= 0):
                raise ValueError("harmful_count must be a non-negative int")

            scrubbed_entry = scrubber.scrub_obj(new_entry, env=env)
            if not isinstance(scrubbed_entry, dict):
                raise ValueError("Scrubbed L4 entry must be a dict")
            # Ensure critical invariants remain exact after scrubbing.
            scrubbed_entry["id"] = entry_id
            scrubbed_entry["source_tx_id"] = resolved_tx_id
            scrubbed_entry["taint_state"] = TAINT_CLEAN

            if entry_id in idx_by_id:
                entries[idx_by_id[entry_id]] = scrubbed_entry
            else:
                entries.append(scrubbed_entry)

            active_count = sum(1 for item in entries if item.get("status", "active") == "active")
            if active_count > max_active:
                raise ValueError(
                    f"L4 store {target_store!r} active entry limit ({max_active}) exceeded ({active_count})"
                )

        elif op == "deprecate":
            if entry_id not in idx_by_id:
                raise ValueError(f"Cannot deprecate missing entry {entry_id!r} in {target_store}")
            idx = idx_by_id[entry_id]
            updated = copy.deepcopy(entries[idx])
            updated["status"] = "archived"
            updated["invalid_at"] = now_iso
            if "reason" in payload:
                updated["deprecation_reason"] = payload["reason"]
            if "superseded_by" in payload:
                updated["superseded_by"] = payload["superseded_by"]
            updated["deprecated_tx_id"] = resolved_tx_id
            scrubbed_updated = scrubber.scrub_obj(updated, env=env)
            if not isinstance(scrubbed_updated, dict):
                raise ValueError("Scrubbed L4 entry must be a dict")
            entries[idx] = scrubbed_updated

        elif op == "bump_helpful":
            if entry_id not in idx_by_id:
                raise ValueError(f"Cannot bump_helpful on missing entry {entry_id!r} in {target_store}")
            idx = idx_by_id[entry_id]
            cur_val = entries[idx].get("helpful_count", 0)
            if type(cur_val) is not int:
                cur_val = int(cur_val)
            entries[idx]["helpful_count"] = cur_val + 1

        elif op == "bump_harmful":
            if entry_id not in idx_by_id:
                raise ValueError(f"Cannot bump_harmful on missing entry {entry_id!r} in {target_store}")
            idx = idx_by_id[entry_id]
            cur_val = entries[idx].get("harmful_count", 0)
            if type(cur_val) is not int:
                cur_val = int(cur_val)
            entries[idx]["harmful_count"] = cur_val + 1

        serialized = "".join(json.dumps(item, ensure_ascii=False) + "\n" for item in entries)
        atomic_write_text(target_file, serialized, mode=0o600, lock_path=store_lock)


def merge_delta(
    state_home: str | Path,
    run_id: str,
    *,
    current_tx_id: str,
    env: Mapping[str, str] | None = None,
    now: datetime.datetime | None = None,
) -> dict[str, Any]:
    """Commit staged L4 proposals idempotently with Sticky Taint Guard and 4 fail-closed rules."""
    safe_run_id = validate_run_id(run_id)
    if (
        not isinstance(current_tx_id, str)
        or not current_tx_id.strip()
        or current_tx_id.strip() == CURRENT_RUN_TX_PLACEHOLDER
    ):
        raise ValueError(f"Invalid current_tx_id: {current_tx_id!r}")
    resolved_current_tx = current_tx_id.strip()
    home_path = Path(state_home)
    now_iso = _utc_now_iso(now)

    # Sticky Taint Guard Step 1: check active run taint before reading/writing any L4 file.
    session_taint = home_resolver.read_taint(home_path, safe_run_id)
    if session_taint != TAINT_CLEAN:
        raise TaintViolationError(
            f"Run {safe_run_id!r} has taint_state={session_taint!r}; L4 write denied (exit {TAINT_EXIT_CODE})"
        )

    with run_state_lock(home_path, safe_run_id) as run_lock:
        # Re-check under run_state_lock against concurrent taint escalation.
        session_taint = home_resolver.read_taint(home_path, safe_run_id)
        if session_taint != TAINT_CLEAN:
            raise TaintViolationError(
                f"Run {safe_run_id!r} has taint_state={session_taint!r}; L4 write denied (exit {TAINT_EXIT_CODE})"
            )

        prop_file = proposals_path(home_path, safe_run_id)
        if prop_file.is_symlink():
            raise ValueError(f"Refusing to read symlinked l4_proposals.jsonl: {prop_file}")
        if not prop_file.is_file():
            return {
                "run_id": safe_run_id,
                "current_tx_id": resolved_current_tx,
                "committed": 0,
                "skipped_idempotent": 0,
                "stores_touched": [],
            }

        raw_proposals = _read_jsonl_entries_unlocked(prop_file)
        if not raw_proposals:
            return {
                "run_id": safe_run_id,
                "current_tx_id": resolved_current_tx,
                "committed": 0,
                "skipped_idempotent": 0,
                "stores_touched": [],
            }

        comm_file = committed_path(home_path, safe_run_id)
        committed_records, committed_keys = _load_committed_state(comm_file, safe_run_id)

        pending: list[dict[str, Any]] = []
        seen_batch_keys: set[tuple[str, str, str]] = set()
        skipped_idempotent = 0

        # Pre-validate every uncommitted proposal fail-closed before touching any L4 store file.
        for idx, prop in enumerate(raw_proposals, start=1):
            target_store = prop.get("target_store")
            op = prop.get("op")
            entry_id = prop.get("entry_id")
            payload = prop.get("payload")

            if target_store not in VALID_STORES:
                raise ValueError(f"Proposal #{idx}: invalid target_store {target_store!r}")
            if op not in VALID_OPS:
                raise ValueError(f"Proposal #{idx}: invalid op {op!r}")
            if not isinstance(entry_id, str) or not entry_id.strip():
                raise ValueError(f"Proposal #{idx}: entry_id must be a non-empty string")
            if not isinstance(payload, dict):
                raise ValueError(f"Proposal #{idx}: payload must be a JSON object")

            # Rule 1: entry_id == payload["id"]
            if entry_id != payload.get("id"):
                raise ValueError(
                    f"Proposal #{idx}: entry_id ({entry_id!r}) != payload['id'] ({payload.get('id')!r})"
                )

            # Rule 2: resolve "$CURRENT_RUN_TX" / None and enforce envelope == payload source_tx_id
            resolved_env_tx = _resolve_tx_id(
                prop.get("source_tx_id"), resolved_current_tx, f"Proposal #{idx}.source_tx_id"
            )
            resolved_pay_tx = _resolve_tx_id(
                payload.get("source_tx_id"),
                resolved_current_tx,
                f"Proposal #{idx}.payload.source_tx_id",
            )
            if resolved_env_tx != resolved_pay_tx:
                raise ValueError(
                    f"Proposal #{idx}: resolved source_tx_id mismatch "
                    f"({resolved_env_tx!r} != {resolved_pay_tx!r})"
                )

            # Rule 3: exact int 1 for bump_helpful / bump_harmful
            if op in ("bump_helpful", "bump_harmful"):
                _validate_delta_one(payload.get("delta"), f"Proposal #{idx}.payload.delta")

            key = (entry_id, op, resolved_env_tx)
            if key in committed_keys or key in seen_batch_keys:
                skipped_idempotent += 1
                continue
            seen_batch_keys.add(key)

            # Rule 4: Sticky Taint + tx_index.sqlite + .jsonl.gz fallback verification
            try:
                tx_rec = ledger.read_tx_record(home_path, resolved_env_tx)
            except FileNotFoundError as exc:
                raise TaintViolationError(
                    f"Proposal #{idx}: backing ledger file missing for source_tx_id {resolved_env_tx!r}"
                ) from exc

            if tx_rec is None:
                raise TaintViolationError(
                    f"Proposal #{idx}: source_tx_id {resolved_env_tx!r} not found in tx_index.sqlite"
                )
            tx_taint = tx_rec.get("taint_state")
            if tx_taint != TAINT_CLEAN:
                raise TaintViolationError(
                    f"Proposal #{idx}: source_tx_id {resolved_env_tx!r} has taint_state={tx_taint!r}"
                )
            if op == "add":
                if payload.get("taint_state") != TAINT_CLEAN:
                    raise TaintViolationError(
                        f"Proposal #{idx}: payload.taint_state={payload.get('taint_state')!r} != 'clean'"
                    )
                _validate_ref_files(payload.get("ref_files", []))

            pending.append(
                {
                    "target_store": target_store,
                    "op": op,
                    "entry_id": entry_id,
                    "resolved_tx_id": resolved_env_tx,
                    "payload": payload,
                }
            )

        committed_count = 0
        stores_touched: list[str] = []
        for item in pending:
            _apply_delta_to_store(
                home_path,
                target_store=item["target_store"],
                op=item["op"],
                entry_id=item["entry_id"],
                resolved_tx_id=item["resolved_tx_id"],
                payload=item["payload"],
                now_iso=now_iso,
                env=env,
            )
            committed_records.append(
                {
                    "entry_id": item["entry_id"],
                    "op": item["op"],
                    "tx_id": item["resolved_tx_id"],
                    "target_store": item["target_store"],
                    "committed_at": now_iso,
                }
            )
            _save_committed_state(
                comm_file,
                run_id=safe_run_id,
                current_tx_id=resolved_current_tx,
                records=committed_records,
                lock_path=run_lock,
                now_iso=now_iso,
            )
            committed_count += 1
            if item["target_store"] not in stores_touched:
                stores_touched.append(item["target_store"])

    return {
        "run_id": safe_run_id,
        "current_tx_id": resolved_current_tx,
        "committed": committed_count,
        "skipped_idempotent": skipped_idempotent,
        "stores_touched": stores_touched,
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cipher.context_state.memory_store",
        description="Muse Cipher L4 Curated Memory Store (MemGuard split + Sticky Taint Guard)",
    )
    sub = parser.add_subparsers(dest="subcmd", required=True)

    p_merge = sub.add_parser("merge-delta", help="Idempotently commit staged L4 proposals")
    p_merge.add_argument("--state-home", default=None, help="Override $STATE_HOME")
    p_merge.add_argument("--run-id", required=True, help="Active run_id")
    p_merge.add_argument("--current-tx-id", required=True, help="Valid L2 tx_id from Step 5")
    p_merge.add_argument("--json", action="store_true", help="Emit JSON output (default)")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.subcmd == "merge-delta":
        state_home = (
            Path(args.state_home).expanduser() if args.state_home else resolve_state_home()
        )
        try:
            result = merge_delta(
                state_home,
                args.run_id,
                current_tx_id=args.current_tx_id,
            )
        except TaintViolationError as exc:
            sys.stderr.write(f"ERROR: TAINT_VIOLATION: {exc}\n")
            return TAINT_EXIT_CODE
        except ValueError as exc:
            sys.stderr.write(f"ERROR: CONTRACT_VIOLATION: {exc}\n")
            return CONTRACT_EXIT_CODE
        print(json.dumps(result, ensure_ascii=False))
        return 0
    return CONTRACT_EXIT_CODE


if __name__ == "__main__":
    raise SystemExit(main())
