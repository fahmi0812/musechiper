"""L1 Working Memory store (`<workspace>/.muse-cipher/state/`) for Muse Cipher.

Manages the 4 Apple ML JSON files (`task_spec.json`, `data_schemas.json`,
`tool_configs.json`, `output_constraints.json`) and `dead_ends.jsonl` under
`run_state_lock`, enforcing:
- Fail-closed schema validation and Trust Boundary key rejection (`task_spec.json`)
- Recursive secret/PII scrubbing before serialization (`scrubber.scrub_obj`)
- 16 KB (`MAX_JSON_BYTES = 16384`) size limit per L1 JSON file
- 50 active line limit (`MAX_DEAD_ENDS = 50`) on `dead_ends.jsonl`
- Host-authoritative monotonic sticky `taint_state` (`read_taint`)
- Atomic writes (`io_safe`) and `diff_guard.refresh_diff_baseline()`
- L1 taint inspection (`inspect_l1_taint`) and CoT clearing (`build_clean_turn_context`)
"""

from __future__ import annotations

import copy
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
from typing import Any, Mapping

from cipher.action_interface import scrubber
from cipher.context_state.home_resolver import (
    TAINT_CLEAN,
    TAINT_EXTERNAL,
    read_taint,
    resolve_state_home,
)
from cipher.context_state.io_safe import (
    atomic_write_text,
    run_state_lock,
    validate_run_id,
)
from cipher.verification import diff_guard

MAX_JSON_BYTES = 16384
MAX_DEAD_ENDS = 50
MAX_ERROR_SIG_CHARS = 200

STATE_REL_DIR = Path(".muse-cipher") / "state"
STATE_JSON_FILES = (
    "task_spec.json",
    "data_schemas.json",
    "tool_configs.json",
    "output_constraints.json",
)
DEAD_ENDS_FILENAME = "dead_ends.jsonl"

FORBIDDEN_TASK_SPEC_KEYS = frozenset(
    {
        "repro_cmd_allowlist",
        "repro_cmd_sha256",
        "edge_probes",
        "verify_cmd_sha256",
        "passes",
    }
)

_RAW_COT_KEYS = frozenset(
    {
        "cot",
        "raw_cot",
        "thinking",
        "thinking_trace",
        "reasoning",
        "reasoning_trace",
        "raw_transcript",
        "transcript",
        "messages",
    }
)

VALID_TAINT_STATES = frozenset({TAINT_CLEAN, TAINT_EXTERNAL})
VALID_TASK_TYPES = frozenset({"bugfix", "feature", "refactor", "docs_config"})
VALID_SIDECHAT_DRIVERS = frozenset({"cli_subproc"})
VALID_INFERENCE_BACKENDS = frozenset({"replay_stub", "local_openai_compat"})
VALID_VERIFICATION_SCOPES = frozenset(
    {
        "verified-local",
        "verified-local-fast",
        "verified-live",
        "contract-replay",
        "unverified",
        "abstained",
    }
)
VALID_DEAD_END_STATUSES = frozenset({"blocked", "reverted"})

_FINGERPRINT_RE = re.compile(r"^[0-9a-fA-F]{12}$")


def state_dir(workspace: str | Path) -> Path:
    """Return `<workspace>/.muse-cipher/state`."""
    return Path(workspace) / STATE_REL_DIR


def compute_fingerprint(hypothesis: str, error_sig: str) -> str:
    """Compute a deterministic 12-char lowercase hex SHA-256 fingerprint."""
    if not isinstance(hypothesis, str) or not isinstance(error_sig, str):
        raise ValueError("hypothesis and error_sig must be strings")
    digest = hashlib.sha256(f"{hypothesis}\0{error_sig}".encode("utf-8")).hexdigest()
    return digest[:12]


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _require_mapping(obj: Any, label: str) -> dict[str, Any]:
    if not isinstance(obj, Mapping):
        raise ValueError(f"{label} must be a JSON object")
    return copy.deepcopy(dict(obj))


def _require_non_empty_str(obj: Mapping[str, Any], key: str, label: str) -> str:
    val = obj.get(key)
    if not isinstance(val, str) or not val.strip():
        raise ValueError(f"{label}.{key} must be a non-empty string")
    return val


def _require_str_list(
    obj: Mapping[str, Any],
    key: str,
    label: str,
    *,
    min_len: int = 0,
    non_empty_items: bool = False,
) -> list[str]:
    val = obj.get(key)
    if not isinstance(val, list):
        raise ValueError(f"{label}.{key} must be a list of strings")
    if len(val) < min_len:
        raise ValueError(f"{label}.{key} must contain at least {min_len} item(s)")
    for idx, item in enumerate(val):
        if not isinstance(item, str):
            raise ValueError(f"{label}.{key}[{idx}] must be a string")
        if non_empty_items and not item.strip():
            raise ValueError(f"{label}.{key}[{idx}] must be a non-empty string")
    return list(val)


def _require_bool(obj: Mapping[str, Any], key: str, label: str) -> bool:
    val = obj.get(key)
    if not isinstance(val, bool):
        raise ValueError(f"{label}.{key} must be a boolean")
    return val


def _require_int(
    obj: Mapping[str, Any],
    key: str,
    label: str,
    *,
    exact: int | None = None,
    min_val: int | None = None,
    max_val: int | None = None,
) -> int:
    val = obj.get(key)
    if not _is_int(val):
        raise ValueError(f"{label}.{key} must be an integer")
    if exact is not None and val != exact:
        raise ValueError(f"{label}.{key} must equal {exact}")
    if min_val is not None and val < min_val:
        raise ValueError(f"{label}.{key} must be >= {min_val}")
    if max_val is not None and val > max_val:
        raise ValueError(f"{label}.{key} must be <= {max_val}")
    return val


def _require_iso8601(obj: Mapping[str, Any], key: str, label: str) -> str:
    val = _require_non_empty_str(obj, key, label)
    normalized = val[:-1] + "+00:00" if val.endswith("Z") else val
    try:
        datetime.datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise ValueError(f"{label}.{key} must be valid ISO-8601: {val!r}") from exc
    return val


def _require_taint_state(obj: Mapping[str, Any], label: str) -> str:
    val = obj.get("taint_state")
    if not isinstance(val, str) or val not in VALID_TAINT_STATES:
        raise ValueError(
            f"{label}.taint_state must be one of {sorted(VALID_TAINT_STATES)}, got {val!r}"
        )
    return val


def _find_forbidden_keys(obj: Any, forbidden: frozenset[str]) -> list[str]:
    hits: list[str] = []
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            ks = str(k)
            if ks in forbidden:
                hits.append(ks)
            hits.extend(_find_forbidden_keys(v, forbidden))
    elif isinstance(obj, list):
        for item in obj:
            hits.extend(_find_forbidden_keys(item, forbidden))
    return hits


def _validate_task_spec(data: dict[str, Any]) -> dict[str, Any]:
    label = "task_spec.json"
    forbidden_hits = _find_forbidden_keys(data, FORBIDDEN_TASK_SPEC_KEYS)
    if forbidden_hits:
        raise ValueError(
            f"{label} contains forbidden Host Control State key(s): {sorted(set(forbidden_hits))}"
        )
    _require_int(data, "schema_version", label, exact=1)
    _require_non_empty_str(data, "task_id", label)
    task_type = _require_non_empty_str(data, "task_type", label)
    if task_type not in VALID_TASK_TYPES:
        raise ValueError(f"{label}.task_type must be one of {sorted(VALID_TASK_TYPES)}")
    _require_non_empty_str(data, "goal", label)
    _require_str_list(data, "acceptance_criteria", label, min_len=1, non_empty_items=True)
    _require_str_list(data, "target_paths", label)
    _require_str_list(data, "out_of_scope", label)
    _require_taint_state(data, label)
    _require_iso8601(data, "updated_at", label)
    return data


def _validate_data_schemas(data: dict[str, Any]) -> dict[str, Any]:
    label = "data_schemas.json"
    _require_int(data, "schema_version", label, exact=1)
    _require_non_empty_str(data, "task_id", label)
    _require_taint_state(data, label)
    if not isinstance(data.get("entities"), dict):
        raise ValueError(f"{label}.entities must be an object")
    _require_str_list(data, "invariants", label)
    return data


def _validate_tool_configs(data: dict[str, Any]) -> dict[str, Any]:
    label = "tool_configs.json"
    _require_int(data, "schema_version", label, exact=1)
    _require_non_empty_str(data, "workspace_root", label)
    if "scratch_log_dir" not in data:
        data["scratch_log_dir"] = ".tmp/run_logs"
    else:
        _require_non_empty_str(data, "scratch_log_dir", label)

    test_cmds = data.get("test_cmds")
    if not isinstance(test_cmds, Mapping):
        raise ValueError(f"{label}.test_cmds must be an object")
    for subkey in ("fast", "full"):
        _require_str_list(test_cmds, subkey, f"{label}.test_cmds")

    driver = _require_non_empty_str(data, "sidechat_driver", label)
    if driver not in VALID_SIDECHAT_DRIVERS:
        raise ValueError(
            f"{label}.sidechat_driver must be one of {sorted(VALID_SIDECHAT_DRIVERS)}"
        )

    backend = _require_non_empty_str(data, "inference_backend", label)
    if backend not in VALID_INFERENCE_BACKENDS:
        raise ValueError(
            f"{label}.inference_backend must be one of {sorted(VALID_INFERENCE_BACKENDS)}"
        )

    _require_int(data, "sidechat_max_active", label, min_val=0, max_val=2)
    _require_taint_state(data, label)
    return data


def _validate_output_constraints(data: dict[str, Any]) -> dict[str, Any]:
    label = "output_constraints.json"
    _require_int(data, "schema_version", label, exact=1)
    _require_int(data, "stdout_max_chars", label, min_val=1)
    _require_bool(data, "require_source_id", label)
    _require_bool(data, "require_repro_for_bugfix", label)
    _require_bool(data, "allow_abstain", label)

    scope = _require_non_empty_str(data, "verification_scope", label)
    if scope not in VALID_VERIFICATION_SCOPES:
        raise ValueError(
            f"{label}.verification_scope must be one of {sorted(VALID_VERIFICATION_SCOPES)}"
        )

    _require_taint_state(data, label)
    _require_str_list(data, "negative_boundaries", label)
    return data


_VALIDATORS = {
    "task_spec.json": _validate_task_spec,
    "data_schemas.json": _validate_data_schemas,
    "tool_configs.json": _validate_tool_configs,
    "output_constraints.json": _validate_output_constraints,
}


def _validate_dead_end(data: dict[str, Any], *, allow_missing_fingerprint: bool) -> dict[str, Any]:
    label = DEAD_ENDS_FILENAME
    _require_iso8601(data, "ts", label)
    _require_non_empty_str(data, "task_id", label)
    hypothesis = _require_non_empty_str(data, "hypothesis", label)

    error_sig = data.get("error_sig")
    if not isinstance(error_sig, str) or not error_sig.startswith("ERROR:"):
        raise ValueError(f"{label}.error_sig must be a string starting with 'ERROR:'")
    if len(error_sig) > MAX_ERROR_SIG_CHARS:
        raise ValueError(
            f"{label}.error_sig must be <= {MAX_ERROR_SIG_CHARS} characters (got {len(error_sig)})"
        )

    fp = data.get("fingerprint")
    if fp is None and allow_missing_fingerprint:
        pass
    elif not isinstance(fp, str) or not _FINGERPRINT_RE.match(fp):
        raise ValueError(f"{label}.fingerprint must be a 12-char hex string")

    _require_int(data, "attempt_count", label, min_val=1)
    status = _require_non_empty_str(data, "status", label)
    if status not in VALID_DEAD_END_STATUSES:
        raise ValueError(f"{label}.status must be one of {sorted(VALID_DEAD_END_STATUSES)}")
    _require_taint_state(data, label)
    return data


def _ensure_state_dirs(ws: Path) -> Path:
    mc_dir = ws / ".muse-cipher"
    st_dir = mc_dir / "state"
    st_dir.mkdir(parents=True, exist_ok=True)
    for d in (mc_dir, st_dir):
        try:
            os.chmod(d, 0o700)
        except OSError:
            pass
    return st_dir


def _maybe_refresh_diff_baseline(ws: Path, home: Path, safe_run_id: str) -> None:
    bpath = home / "runs" / safe_run_id / "diff_baseline.json"
    if bpath.is_file() or (ws / ".git").exists():
        diff_guard.refresh_diff_baseline(ws, home, safe_run_id, hold_lock=False)


def write_state_file(
    workspace: str | Path,
    filename: str,
    payload: Mapping[str, Any],
    state_home: str | Path | None = None,
    run_id: str = "",
    *,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Validate, scrub, enforce sticky taint + <=16 KB, and atomically write an L1 JSON file."""
    if filename not in _VALIDATORS:
        raise ValueError(
            f"Unsupported L1 state filename {filename!r}; expected one of {sorted(_VALIDATORS)}"
        )
    safe_run_id = validate_run_id(run_id)
    ws = Path(workspace)
    home = Path(state_home) if state_home is not None else resolve_state_home(env)

    raw_copy = _require_mapping(payload, filename)
    validator = _VALIDATORS[filename]
    validated = validator(raw_copy)

    scrubbed = scrubber.scrub_obj(validated, env=env)
    if not isinstance(scrubbed, dict):
        raise ValueError(f"{filename} scrubbed output must be a dict")

    with run_state_lock(home, safe_run_id) as lock_path:
        session_taint = read_taint(home, safe_run_id)
        if session_taint == TAINT_EXTERNAL or scrubbed.get("taint_state") == TAINT_EXTERNAL:
            scrubbed["taint_state"] = TAINT_EXTERNAL
        else:
            scrubbed["taint_state"] = TAINT_CLEAN

        validator(scrubbed)

        serialized = json.dumps(scrubbed, indent=2, ensure_ascii=False) + "\n"
        encoded_size = len(serialized.encode("utf-8"))
        if encoded_size > MAX_JSON_BYTES:
            raise ValueError(
                f"{filename} exceeds {MAX_JSON_BYTES} bytes limit ({encoded_size} bytes)"
            )

        st_dir = _ensure_state_dirs(ws)
        target_path = st_dir / filename
        if target_path.is_symlink():
            raise ValueError(f"Refusing to write symlinked L1 state file: {target_path}")

        atomic_write_text(target_path, serialized, mode=0o600, lock_path=lock_path)
        _maybe_refresh_diff_baseline(ws, home, safe_run_id)

    return scrubbed


def read_state_file(workspace: str | Path, filename: str) -> dict[str, Any]:
    """Read and validate one L1 JSON file from `<workspace>/.muse-cipher/state/`."""
    if filename not in _VALIDATORS:
        raise ValueError(
            f"Unsupported L1 state filename {filename!r}; expected one of {sorted(_VALIDATORS)}"
        )
    target_path = state_dir(workspace) / filename
    if target_path.is_symlink():
        raise ValueError(f"Refusing to read symlinked L1 state file: {target_path}")
    raw_bytes = target_path.read_bytes()
    if len(raw_bytes) > MAX_JSON_BYTES:
        raise ValueError(f"{filename} exceeds {MAX_JSON_BYTES} bytes limit ({len(raw_bytes)} bytes)")
    data = json.loads(raw_bytes.decode("utf-8"))
    parsed = _require_mapping(data, filename)
    return _VALIDATORS[filename](parsed)


def _read_dead_ends_unlocked(path: Path) -> list[dict[str, Any]]:
    if path.is_symlink():
        raise ValueError(f"Refusing to read symlinked dead_ends.jsonl: {path}")
    if not path.is_file():
        return []
    entries: list[dict[str, Any]] = []
    for line_no, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{DEAD_ENDS_FILENAME}:{line_no} invalid JSON") from exc
        if not isinstance(obj, dict):
            raise ValueError(f"{DEAD_ENDS_FILENAME}:{line_no} must be a JSON object")
        entries.append(obj)
    return entries


def append_dead_end(
    workspace: str | Path,
    entry: Mapping[str, Any],
    state_home: str | Path | None = None,
    run_id: str = "",
    *,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Validate, scrub, enforce sticky taint & <=50 active lines, and write `dead_ends.jsonl`."""
    safe_run_id = validate_run_id(run_id)
    ws = Path(workspace)
    home = Path(state_home) if state_home is not None else resolve_state_home(env)

    raw_copy = _require_mapping(entry, DEAD_ENDS_FILENAME)
    _validate_dead_end(raw_copy, allow_missing_fingerprint=True)

    scrubbed = scrubber.scrub_obj(raw_copy, env=env)
    if not isinstance(scrubbed, dict):
        raise ValueError(f"{DEAD_ENDS_FILENAME} entry must scrub to a dict")

    if scrubbed.get("fingerprint") is None:
        scrubbed["fingerprint"] = compute_fingerprint(
            scrubbed["hypothesis"], scrubbed["error_sig"]
        )

    with run_state_lock(home, safe_run_id) as lock_path:
        session_taint = read_taint(home, safe_run_id)
        if session_taint == TAINT_EXTERNAL or scrubbed.get("taint_state") == TAINT_EXTERNAL:
            scrubbed["taint_state"] = TAINT_EXTERNAL
        else:
            scrubbed["taint_state"] = TAINT_CLEAN

        _validate_dead_end(scrubbed, allow_missing_fingerprint=False)

        st_dir = _ensure_state_dirs(ws)
        target_path = st_dir / DEAD_ENDS_FILENAME
        existing = _read_dead_ends_unlocked(target_path)

        if session_taint == TAINT_EXTERNAL:
            for item in existing:
                item["taint_state"] = TAINT_EXTERNAL

        combined = existing + [scrubbed]
        if len(combined) > MAX_DEAD_ENDS:
            combined = combined[-MAX_DEAD_ENDS:]

        text = "".join(json.dumps(item, ensure_ascii=False) + "\n" for item in combined)
        atomic_write_text(target_path, text, mode=0o600, lock_path=lock_path)
        _maybe_refresh_diff_baseline(ws, home, safe_run_id)

    return scrubbed


def read_dead_ends(
    workspace: str | Path,
    *,
    limit: int | None = None,
) -> list[dict[str, Any]]:
    """Read entries from `<workspace>/.muse-cipher/state/dead_ends.jsonl`."""
    if limit is not None and (not _is_int(limit) or limit < 0):
        raise ValueError("limit must be a non-negative integer")
    entries = _read_dead_ends_unlocked(state_dir(workspace) / DEAD_ENDS_FILENAME)
    if limit is None:
        return entries
    if limit == 0:
        return []
    return entries[-limit:]


def inspect_l1_taint(workspace: str | Path) -> tuple[bool, list[str]]:
    """Check all existing L1 state files for `taint_state == 'tainted_external'`."""
    st_dir = state_dir(workspace)
    if not st_dir.is_dir():
        return False, []

    tainted_files: list[str] = []
    for fname in STATE_JSON_FILES:
        fpath = st_dir / fname
        if not fpath.exists() and not fpath.is_symlink():
            continue
        if fpath.is_symlink():
            raise ValueError(f"Refusing to inspect symlinked L1 state file: {fpath}")
        if not fpath.is_file():
            continue
        raw_bytes = fpath.read_bytes()
        if len(raw_bytes) > MAX_JSON_BYTES:
            raise ValueError(f"{fname} exceeds {MAX_JSON_BYTES} bytes limit")
        data = json.loads(raw_bytes.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError(f"{fname} must contain a JSON object")
        if data.get("taint_state") == TAINT_EXTERNAL:
            tainted_files.append(fname)

    de_path = st_dir / DEAD_ENDS_FILENAME
    if de_path.exists() or de_path.is_symlink():
        for rec in _read_dead_ends_unlocked(de_path):
            if rec.get("taint_state") == TAINT_EXTERNAL:
                tainted_files.append(DEAD_ENDS_FILENAME)
                break

    return len(tainted_files) > 0, tainted_files


def _strip_raw_cot_keys(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {
            k: _strip_raw_cot_keys(v)
            for k, v in obj.items()
            if str(k).strip().lower() not in _RAW_COT_KEYS
        }
    if isinstance(obj, list):
        return [_strip_raw_cot_keys(v) for v in obj]
    return obj


def build_clean_turn_context(
    workspace: str | Path,
    *,
    max_dead_ends: int = 10,
) -> dict[str, Any]:
    """Rebuild structured L1 context for the next turn without raw CoT/thinking history."""
    if not _is_int(max_dead_ends) or max_dead_ends < 0:
        raise ValueError("max_dead_ends must be a non-negative integer")

    st_dir = state_dir(workspace)
    context: dict[str, Any] = {}
    for fname in STATE_JSON_FILES:
        key = fname[:-5]  # strip .json
        fpath = st_dir / fname
        if fpath.is_file() or fpath.is_symlink():
            data = read_state_file(workspace, fname)
            context[key] = _strip_raw_cot_keys(data)
        else:
            context[key] = None

    all_dead_ends = _read_dead_ends_unlocked(st_dir / DEAD_ENDS_FILENAME)
    if max_dead_ends == 0:
        recent_dead_ends: list[dict[str, Any]] = []
    else:
        recent_dead_ends = [
            _strip_raw_cot_keys(item) for item in all_dead_ends[-max_dead_ends:]
        ]

    tainted, tainted_files = inspect_l1_taint(workspace)
    context["dead_ends"] = recent_dead_ends
    context["dead_ends_total"] = len(all_dead_ends)
    context["tainted"] = tainted
    context["tainted_files"] = tainted_files
    return context
