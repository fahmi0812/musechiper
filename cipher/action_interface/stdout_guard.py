"""Host-side stdout/stderr guard for Muse Cipher.

Scrubs secrets/PII, persists full logs atomically under `<workspace>/.tmp/run_logs/{clean,tainted}/`,
updates `$STATE_HOME/runs/<run_id>/run_logs_manifest.json`, refreshes `diff_baseline.json` under
`run_state.lock`, and returns a bounded (<= max_chars) context snippet prioritizing `ERROR:` lines.
"""

from __future__ import annotations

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
    read_taint,
)
from cipher.context_state.io_safe import (
    atomic_write_json,
    atomic_write_text,
    run_state_lock,
    validate_run_id,
)
from cipher.verification.diff_guard import refresh_diff_baseline

_SEQ_RE_TEMPLATE = r"^{run_id}_(\d{{4}})_"


def _utc_now_iso() -> str:
    return (
        datetime.datetime.now(datetime.timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


def _sanitize_label(label: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", str(label or "")).strip("._-")
    if not cleaned:
        return "tool"
    return cleaned[:48]


def _next_log_seq(
    ws: Path,
    safe_run_id: str,
    logs_list: list[dict[str, Any]],
) -> int:
    max_seq = len(logs_list)
    seq_re = re.compile(_SEQ_RE_TEMPLATE.format(run_id=re.escape(safe_run_id)))

    for entry in logs_list:
        if isinstance(entry, dict):
            bname = str(entry.get("basename", ""))
            m = seq_re.match(bname)
            if m:
                max_seq = max(max_seq, int(m.group(1)))

    for bucket in ("clean", "tainted"):
        bdir = ws / ".tmp" / "run_logs" / bucket
        if bdir.is_dir():
            for p in bdir.iterdir():
                m = seq_re.match(p.name)
                if m:
                    max_seq = max(max_seq, int(m.group(1)))

    return max_seq + 1


def _format_context_output(
    scrubbed_output: str,
    *,
    rel_path: str,
    basename: str,
    max_chars: int,
) -> tuple[str, bool]:
    if max_chars <= 0:
        return "", len(scrubbed_output) > 0

    total_chars = len(scrubbed_output)
    if total_chars <= max_chars:
        return scrubbed_output, False

    marker = f"\n[...truncated {total_chars} chars; log: {rel_path}]"
    if len(marker) > max_chars:
        marker = f"\n[log: {basename}]"
    if len(marker) > max_chars:
        marker = marker[:max_chars]

    budget = max_chars - len(marker)
    if budget <= 0:
        return marker[:max_chars], True

    lines = scrubbed_output.splitlines()
    error_lines = [line for line in lines if line.lstrip().startswith("ERROR:")]

    if error_lines:
        selected_errors: list[str] = []
        used = 0
        for line in error_lines:
            need = len(line) + (1 if selected_errors else 0)
            if used + need <= budget:
                selected_errors.append(line)
                used += need
            elif not selected_errors:
                selected_errors.append(line[:budget])
                used = len(selected_errors[0])
                break
            else:
                rem_err = budget - used - 1
                if rem_err >= 20:
                    selected_errors.append(line[:rem_err])
                    used += 1 + rem_err
                break

        rem = budget - used - (1 if selected_errors else 0)
        head_lines: list[str] = []
        if rem >= 24:
            for line in lines:
                if line.lstrip().startswith("ERROR:") or not line:
                    continue
                need = len(line) + (1 if head_lines else 0)
                if need <= rem:
                    head_lines.append(line)
                    rem -= need
                else:
                    if not head_lines and rem >= 16:
                        head_lines.append(line[:rem])
                    break

        if head_lines:
            body = "\n".join(head_lines) + "\n" + "\n".join(selected_errors)
        else:
            body = "\n".join(selected_errors)
    else:
        body = scrubbed_output[:budget]

    result = f"{body}{marker}" if body else marker
    if len(result) > max_chars:
        result = result[:max_chars]
    return result, True


def capture_and_guard_output(
    *,
    output: str,
    workspace: str | Path,
    state_home: str | Path,
    run_id: str,
    label: str = "tool",
    max_chars: int = 500,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Scrub `output`, persist full run log under `run_state_lock`, refresh diff baseline, and truncate context."""
    safe_run_id = validate_run_id(run_id)
    ws = Path(workspace)
    home = Path(state_home)
    label_safe = _sanitize_label(label)

    scrubbed_output = scrubber.scrub_text(output, env=env)

    with run_state_lock(home, safe_run_id) as lock_path:
        taint_state = read_taint(home, safe_run_id)
        bucket = "clean" if taint_state == TAINT_CLEAN else "tainted"

        tmp_dir = ws / ".tmp"
        run_logs_dir = tmp_dir / "run_logs"
        bucket_dir = run_logs_dir / bucket
        bucket_dir.mkdir(parents=True, exist_ok=True)
        for d in (run_logs_dir, bucket_dir):
            try:
                os.chmod(d, 0o700)
            except OSError:
                pass

        manifest_path = home / "runs" / safe_run_id / "run_logs_manifest.json"
        if manifest_path.is_file():
            try:
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                if not isinstance(manifest, dict):
                    manifest = {"run_id": safe_run_id, "logs": []}
            except (OSError, ValueError, json.JSONDecodeError):
                manifest = {"run_id": safe_run_id, "logs": []}
        else:
            manifest = {"run_id": safe_run_id, "logs": []}

        logs_list = manifest.get("logs")
        if not isinstance(logs_list, list):
            logs_list = []

        seq = _next_log_seq(ws, safe_run_id, logs_list)
        basename = f"{safe_run_id}_{seq:04d}_{label_safe}.log"
        rel_path = f".tmp/run_logs/{bucket}/{basename}"
        log_path = bucket_dir / basename

        full_text = f"# taint_state: {taint_state}\n# run_id: {safe_run_id}\n\n{scrubbed_output}"
        atomic_write_text(log_path, full_text, mode=0o600, lock_path=lock_path)

        raw_bytes = full_text.encode("utf-8")
        sha256 = hashlib.sha256(raw_bytes).hexdigest()
        now_iso = _utc_now_iso()

        logs_list.append(
            {
                "basename": basename,
                "rel_path": rel_path,
                "log_path": str(log_path),
                "bucket": bucket,
                "taint_state": taint_state,
                "bytes": len(raw_bytes),
                "sha256": sha256,
                "created_at": now_iso,
            }
        )

        manifest["run_id"] = safe_run_id
        manifest["taint_state"] = taint_state
        manifest["updated_at"] = now_iso
        manifest["logs"] = logs_list

        atomic_write_json(manifest_path, manifest, mode=0o600, lock_path=lock_path)
        refresh_diff_baseline(ws, home, safe_run_id, hold_lock=False)

    context_text, truncated = _format_context_output(
        scrubbed_output,
        rel_path=rel_path,
        basename=basename,
        max_chars=max_chars,
    )

    return {
        "context_text": context_text,
        "truncated": truncated,
        "taint_state": taint_state,
        "basename": basename,
        "rel_path": rel_path,
        "total_chars": len(scrubbed_output),
    }
