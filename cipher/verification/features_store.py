"""Host-only feature verification store (`$STATE_HOME/runs/<run_id>/features.json`)."""

from __future__ import annotations

import datetime
import hashlib
import json
from pathlib import Path
from typing import Any

from cipher.action_interface import scrubber
from cipher.context_state.home_resolver import read_taint
from cipher.context_state.io_safe import (
    atomic_write_json,
    run_state_lock,
    validate_run_id,
)
from cipher.verification import repro_gate


def _utc_now_iso() -> str:
    return (
        datetime.datetime.now(datetime.timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


def _features_path(state_home: Path, safe_run_id: str) -> Path:
    return state_home / "runs" / safe_run_id / "features.json"


def load_features(state_home: str | Path, run_id: str) -> dict[str, Any]:
    """Load `$STATE_HOME/runs/<run_id>/features.json` (fail-closed if missing or corrupt)."""
    safe_run_id = validate_run_id(run_id)
    fpath = _features_path(Path(state_home), safe_run_id)
    if not fpath.is_file():
        raise FileNotFoundError(f"features.json not found for run_id={safe_run_id}: {fpath}")
    data = json.loads(fpath.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("features"), list):
        raise ValueError(f"Invalid features.json structure at {fpath}")
    return data


def init_features(
    state_home: str | Path,
    run_id: str,
    features: list[dict[str, Any]],
    *,
    task_id: str = "",
) -> dict[str, Any]:
    """Initialize `$STATE_HOME/runs/<run_id>/features.json` with strict Default-FAIL & SHA-256 cmd locks."""
    safe_run_id = validate_run_id(run_id)
    if not isinstance(features, list) or not features:
        raise ValueError("features must be a non-empty list of feature dicts")

    home = Path(state_home)
    seen_ids: set[str] = set()
    normalized: list[dict[str, Any]] = []

    for item in features:
        if not isinstance(item, dict):
            raise ValueError("Each feature entry must be a dict")
        fid = item.get("id")
        if not isinstance(fid, str) or not fid.strip():
            raise ValueError(f"Invalid feature id: {fid!r}")
        if fid in seen_ids:
            raise ValueError(f"Duplicate feature id: {fid!r}")
        seen_ids.add(fid)

        verify_cmd = item.get("verify_cmd")
        if (
            not isinstance(verify_cmd, list)
            or not verify_cmd
            or not all(isinstance(tok, str) for tok in verify_cmd)
            or not verify_cmd[0]
        ):
            raise ValueError(f"Feature {fid!r} verify_cmd must be a non-empty list[str]")

        cmd_copy = list(verify_cmd)
        normalized.append(
            {
                "id": fid,
                "description": str(item.get("description", "")),
                "verify_cmd": cmd_copy,
                "verify_cmd_sha256": repro_gate.canonical_cmd_sha256(cmd_copy),
                "passes": False,
                "verified_by_host": False,
                "evidence_sha256": None,
                "verified_at": None,
                "last_exit_code": None,
                "invalid_probe": False,
                "invalid_reason": "",
            }
        )

    store = scrubber.scrub_obj(
        {
            "schema_version": 1,
            "run_id": safe_run_id,
            "task_id": task_id,
            "features": normalized,
        }
    )

    with run_state_lock(home, safe_run_id) as lock_path:
        atomic_write_json(
            _features_path(home, safe_run_id),
            store,
            mode=0o600,
            lock_path=lock_path,
        )
    return store


def _find_feature(store: dict[str, Any], feature_id: str) -> tuple[int, dict[str, Any]]:
    for idx, feat in enumerate(store.get("features", [])):
        if isinstance(feat, dict) and feat.get("id") == feature_id:
            return idx, feat
    raise KeyError(f"Feature {feature_id!r} not found in features.json")


def _validate_feature_cmd(feat: dict[str, Any]) -> list[str]:
    verify_cmd = feat.get("verify_cmd")
    expected_sha = feat.get("verify_cmd_sha256")
    if (
        not isinstance(verify_cmd, list)
        or not verify_cmd
        or not all(isinstance(tok, str) for tok in verify_cmd)
        or not verify_cmd[0]
    ):
        raise ValueError(f"Invalid verify_cmd for feature {feat.get('id')!r}")
    if (
        not isinstance(expected_sha, str)
        or repro_gate.canonical_cmd_sha256(verify_cmd) != expected_sha
    ):
        raise ValueError(f"verify_cmd_sha256 mismatch for feature {feat.get('id')!r}")
    return list(verify_cmd)


def verify_feature(
    state_home: str | Path,
    run_id: str,
    feature_id: str,
    *,
    workspace: Path,
    repo: Path | None = None,
    allow_sandbox_fallback: bool = True,
    force_fallback: bool = False,
) -> dict[str, Any]:
    """Verify one feature in `ro_verify` sandbox and flip `passes` only on clean rc==0."""
    safe_run_id = validate_run_id(run_id)
    home = Path(state_home)
    ws = Path(workspace)

    with run_state_lock(home, safe_run_id):
        store = load_features(home, safe_run_id)
        _, feat = _find_feature(store, feature_id)
        verify_cmd = _validate_feature_cmd(feat)
        taint_state = read_taint(home, safe_run_id)

    res = repro_gate.run_in_sandbox(
        verify_cmd,
        workspace=ws,
        state_home=home,
        run_id=safe_run_id,
        mode="ro_verify",
        taint_state=taint_state,
        repo=repo,
        allow_sandbox_fallback=allow_sandbox_fallback,
        force_fallback=force_fallback,
    )

    rc = int(res["returncode"])
    stderr_text = str(res.get("stderr", ""))
    stdout_text = str(res.get("stdout", ""))
    invalid, invalid_reason = repro_gate.is_invalid_probe(rc, stderr_text)
    passed = (rc == 0) and (not invalid)

    with run_state_lock(home, safe_run_id) as lock_path:
        store = load_features(home, safe_run_id)
        idx, feat = _find_feature(store, feature_id)
        _validate_feature_cmd(feat)

        feat["last_exit_code"] = rc
        feat["invalid_probe"] = invalid
        feat["invalid_reason"] = invalid_reason
        if passed:
            evidence_bytes = (stdout_text + "\n" + stderr_text).encode("utf-8", "replace")
            feat["passes"] = True
            feat["verified_by_host"] = True
            feat["verified_at"] = _utc_now_iso()
            feat["evidence_sha256"] = hashlib.sha256(evidence_bytes).hexdigest()
        else:
            feat["passes"] = False
            feat["verified_by_host"] = False
            feat["verified_at"] = None
            feat["evidence_sha256"] = None

        store["features"][idx] = feat
        scrubbed_store = scrubber.scrub_obj(store)
        atomic_write_json(
            _features_path(home, safe_run_id),
            scrubbed_store,
            mode=0o600,
            lock_path=lock_path,
        )
        return dict(scrubbed_store["features"][idx])


def all_features_pass(state_home: str | Path, run_id: str) -> bool:
    """Return True only when `features.json` exists, is non-empty, and every feature has `passes is True`."""
    safe_run_id = validate_run_id(run_id)
    home = Path(state_home)
    fpath = _features_path(home, safe_run_id)
    if not fpath.is_file():
        return False

    with run_state_lock(home, safe_run_id):
        try:
            store = load_features(home, safe_run_id)
        except (OSError, ValueError, json.JSONDecodeError):
            return False

    features = store.get("features", [])
    if not features:
        return False
    return all(isinstance(f, dict) and f.get("passes") is True for f in features)
