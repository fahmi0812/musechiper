"""Canonical state home resolver, unified STOP/directives check, and atomic taint_store."""

from __future__ import annotations

import datetime
import json
import os
from pathlib import Path
import re
from typing import Any, Callable, Mapping

from cipher.context_state.io_safe import (
    atomic_write_json,
    run_state_lock,
    validate_run_id,
)

TAINT_CLEAN = "clean"
TAINT_EXTERNAL = "tainted_external"


def resolve_state_home(env: Mapping[str, str] | None = None) -> Path:
    """Resolve state home in exact priority: MUSE_CIPHER_HOME -> MUSE_RSI_HOME -> ~/.muse-rsi."""
    environ = os.environ if env is None else env
    for var in ("MUSE_CIPHER_HOME", "MUSE_RSI_HOME"):
        val = environ.get(var, "")
        if isinstance(val, str) and val.strip():
            return Path(val.strip()).expanduser()
    return Path.home() / ".muse-rsi"


def all_state_homes(env: Mapping[str, str] | None = None) -> list[Path]:
    """Return ordered unique candidate state homes: [$STATE_HOME, $MUSE_RSI_HOME (if set), ~/.muse-rsi]."""
    environ = os.environ if env is None else env
    candidates: list[Path] = [resolve_state_home(environ)]
    muse_rsi_raw = environ.get("MUSE_RSI_HOME", "")
    if isinstance(muse_rsi_raw, str) and muse_rsi_raw.strip():
        candidates.append(Path(muse_rsi_raw.strip()).expanduser())
    candidates.append(Path.home() / ".muse-rsi")

    seen: set[str] = set()
    out: list[Path] = []
    for cand in candidates:
        norm = os.path.normpath(os.path.abspath(str(cand)))
        if norm not in seen:
            seen.add(norm)
            out.append(cand)
    return out


def stop_files_to_check(env: Mapping[str, str] | None = None) -> list[Path]:
    """Return ordered STOP file paths across all state home locations."""
    return [home / "STOP" for home in all_state_homes(env)]


def directives_files_to_check(env: Mapping[str, str] | None = None) -> list[Path]:
    """Return ordered directives.yaml paths across all state home locations."""
    return [home / "directives.yaml" for home in all_state_homes(env)]


def _strip_yaml_scalar(raw: str) -> str:
    s = raw.strip()
    if not s:
        return ""
    if (s[0] == '"' and len(s) >= 2 and s[-1] == '"') or (
        s[0] == "'" and len(s) >= 2 and s[-1] == "'"
    ):
        return s[1:-1]
    # Remove unquoted inline comment
    s = re.sub(r"\s+#.*$", "", s).strip()
    if (s.startswith('"') and s.endswith('"')) or (s.startswith("'") and s.endswith("'")):
        return s[1:-1]
    return s


def _parse_directives_fallback(text: str) -> list[dict[str, Any]]:
    """Lightweight stdlib YAML-subset parser for directives.yaml when PyYAML is unavailable."""
    entries: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None

    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped in {"---", "..."}:
            continue
        if stripped == "directives:" or stripped == "[]":
            continue

        if stripped.startswith("- "):
            if current is not None:
                entries.append(current)
            current = {}
            rest = stripped[2:].strip()
            if rest.startswith("{") and rest.endswith("}"):
                for part in rest[1:-1].split(","):
                    if ":" in part:
                        k, v = part.split(":", 1)
                        current[k.strip()] = _strip_yaml_scalar(v)
            elif ":" in rest:
                k, v = rest.split(":", 1)
                current[k.strip()] = _strip_yaml_scalar(v)
        elif stripped == "-":
            if current is not None:
                entries.append(current)
            current = {}
        elif ":" in stripped and current is not None:
            k, v = stripped.split(":", 1)
            current[k.strip()] = _strip_yaml_scalar(v)

    if current is not None:
        entries.append(current)
    return entries


def _load_directives(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return []

    try:
        import yaml  # type: ignore[import-untyped]
    except ImportError:
        yaml = None

    if yaml is not None:
        try:
            loaded = yaml.safe_load(text)
        except Exception:
            return []
        if isinstance(loaded, dict) and isinstance(loaded.get("directives"), list):
            return [e for e in loaded["directives"] if isinstance(e, dict)]
        if isinstance(loaded, list):
            return [e for e in loaded if isinstance(e, dict)]
        return []

    return _parse_directives_fallback(text)


def is_stop_active(env: Mapping[str, str] | None = None) -> tuple[bool, str | None]:
    """Check STOP files and active STOP entries in directives.yaml across all state homes."""
    for stop_path in stop_files_to_check(env):
        if stop_path.exists():
            return True, f"STOP file present: {stop_path}"

    for dir_path in directives_files_to_check(env):
        for entry in _load_directives(dir_path):
            status = str(entry.get("status", "")).strip().lower()
            directive = str(entry.get("directive", "")).strip().upper()
            if status == "active" and directive.startswith("STOP"):
                entry_id = entry.get("id", "?")
                return True, f"directives.yaml STOP active ({dir_path}): {entry_id}"

    return False, None


def find_snapshot_root(file_path: str | Path) -> Path:
    """Walk upward from `file_path` to find root containing `cipher/__init__.py` and `config/`."""
    start = Path(file_path).resolve()
    candidates = [start, *start.parents]
    for candidate in candidates:
        if (candidate / "cipher" / "__init__.py").is_file() and (candidate / "config").is_dir():
            return candidate
    raise FileNotFoundError(
        f"Snapshot/repo root marker (cipher/__init__.py + config/) not found from {file_path}"
    )


def _utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def read_taint(state_home: str | Path, run_id: str) -> str:
    """Read current taint state for `run_id`; defaults to `'clean'`."""
    safe_run_id = validate_run_id(run_id)
    taint_path = Path(state_home) / "runs" / safe_run_id / "taint.json"
    if not taint_path.is_file():
        return TAINT_CLEAN
    try:
        data = json.loads(taint_path.read_text(encoding="utf-8"))
        val = str(data.get("taint_state", TAINT_CLEAN)).strip()
        return val if val else TAINT_CLEAN
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        return TAINT_CLEAN


def _rewrite_clean_to_tainted(path_str: str) -> str:
    updated = path_str.replace("/run_logs/clean/", "/run_logs/tainted/")
    updated = updated.replace("/artifacts/clean/", "/artifacts/tainted/")
    if updated.startswith("clean/"):
        updated = "tainted/" + updated[len("clean/") :]
    return updated


def _relocate_clean_to_tainted(ws: Path, safe_run_id: str) -> None:
    log_clean_dir = ws / ".tmp" / "run_logs" / "clean"
    log_tainted_dir = ws / ".tmp" / "run_logs" / "tainted"
    if log_clean_dir.is_dir():
        matches = [p for p in log_clean_dir.iterdir() if p.is_file() and p.name.startswith(safe_run_id)]
        if matches:
            log_tainted_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(log_tainted_dir, 0o700)
            for src in matches:
                os.replace(src, log_tainted_dir / src.name)

    art_clean_dir = ws / ".muse-cipher" / "artifacts" / "clean"
    art_tainted_dir = ws / ".muse-cipher" / "artifacts" / "tainted"
    art_prefix = f"sub_{safe_run_id}_"
    if art_clean_dir.is_dir():
        matches = [p for p in art_clean_dir.iterdir() if p.is_file() and p.name.startswith(art_prefix)]
        if matches:
            art_tainted_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(art_tainted_dir, 0o700)
            for src in matches:
                os.replace(src, art_tainted_dir / src.name)


def _update_run_logs_manifest(run_dir: Path, safe_run_id: str, lock_path: Path) -> None:
    manifest_path = run_dir / "run_logs_manifest.json"
    if manifest_path.is_file():
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            if not isinstance(manifest, dict):
                manifest = {"run_id": safe_run_id, "logs": []}
        except (OSError, ValueError, json.JSONDecodeError):
            manifest = {"run_id": safe_run_id, "logs": []}
    else:
        manifest = {"run_id": safe_run_id, "logs": []}

    manifest["run_id"] = safe_run_id
    manifest["taint_state"] = TAINT_EXTERNAL
    manifest["updated_at"] = _utc_now_iso()

    for list_key in ("logs", "entries"):
        items = manifest.get(list_key)
        if isinstance(items, list):
            for entry in items:
                if not isinstance(entry, dict):
                    continue
                entry["taint_state"] = TAINT_EXTERNAL
                if "bucket" in entry:
                    entry["bucket"] = "tainted"
                for path_key in ("rel_path", "log_path", "path"):
                    if isinstance(entry.get(path_key), str):
                        entry[path_key] = _rewrite_clean_to_tainted(entry[path_key])

    atomic_write_json(manifest_path, manifest, mode=0o600, lock_path=lock_path)


def raise_taint(
    state_home: str | Path,
    run_id: str,
    *,
    workspace: str | Path | None = None,
    reason: str = "",
    source: str = "",
    refresh_baseline_cb: Callable[[], Any] | None = None,
) -> dict[str, Any]:
    """Atomically transition run taint to `'tainted_external'` under `run_state.lock`."""
    safe_run_id = validate_run_id(run_id)
    home_path = Path(state_home)
    run_dir = home_path / "runs" / safe_run_id

    with run_state_lock(home_path, safe_run_id) as lock_path:
        if workspace is not None:
            _relocate_clean_to_tainted(Path(workspace), safe_run_id)

        _update_run_logs_manifest(run_dir, safe_run_id, lock_path)

        taint_record = {
            "run_id": safe_run_id,
            "taint_state": TAINT_EXTERNAL,
            "reason": reason,
            "source": source,
            "updated_at": _utc_now_iso(),
        }
        atomic_write_json(run_dir / "taint.json", taint_record, mode=0o600, lock_path=lock_path)

        if refresh_baseline_cb is not None:
            refresh_baseline_cb()
        elif workspace is not None:
            from cipher.verification.diff_guard import refresh_diff_baseline

            refresh_diff_baseline(Path(workspace), home_path, safe_run_id, hold_lock=False)

    return taint_record
