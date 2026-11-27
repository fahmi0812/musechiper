#!/usr/bin/env python3
"""Host-enforced Auto-Sidechat dispatcher (`cli_subproc` v1) for Muse Cipher."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
from typing import Any, Callable
import urllib.error
import urllib.parse
import urllib.request

SNAPSHOT_ROOT = next(
    p for p in Path(__file__).resolve().parents
    if (p / "cipher" / "__init__.py").is_file() and (p / "config").is_dir()
)
sys.path = [str(SNAPSHOT_ROOT)] + [p for p in sys.path if p and p != str(SNAPSHOT_ROOT)]

from cipher.action_interface import scrubber  # noqa: E402
from cipher.context_state import home_resolver, io_safe  # noqa: E402
from cipher.verification import diff_guard  # noqa: E402

SUPPORTED_DRIVER = "cli_subproc"
VALID_BACKENDS = ("replay_stub", "local_openai_compat")
MAX_ACTIVE_SIDECHATS = 2
MAX_SUMMARY_CHARS = 2000

VALID_ROLES = ("worker", "collector", "evaluator", "seal")
EVALUATOR_ROLES = ("evaluator", "seal")
TAINT_CLEAN = home_resolver.TAINT_CLEAN
TAINT_EXTERNAL = home_resolver.TAINT_EXTERNAL

_REASONING_KEYS = frozenset({"cot", "reasoning", "maker_history", "transcript"})
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def compute_authoritative_taint(parent_taint: str, sub_taint: str) -> str:
    """Compute host-authoritative taint state: tainted if either side is not clean."""
    parent_norm = str(parent_taint).strip() if parent_taint is not None else ""
    sub_norm = str(sub_taint).strip() if sub_taint is not None else ""
    if parent_norm != TAINT_CLEAN or sub_norm != TAINT_CLEAN:
        return TAINT_EXTERNAL
    return TAINT_CLEAN


def _strip_reasoning_fields(obj: Any) -> Any:
    """Recursively remove maker CoT/reasoning/history/transcript fields."""
    if isinstance(obj, dict):
        cleaned: dict[Any, Any] = {}
        for key, val in obj.items():
            if isinstance(key, str) and key.strip().lower() in _REASONING_KEYS:
                continue
            cleaned[key] = _strip_reasoning_fields(val)
        return cleaned
    if isinstance(obj, list):
        return [_strip_reasoning_fields(item) for item in obj]
    if isinstance(obj, tuple):
        return tuple(_strip_reasoning_fields(item) for item in obj)
    return obj


def load_seal_fewshots(
    snapshot_root: Path,
    *,
    limit: int = 3,
    preferred: tuple[str, ...] = ("eval-loosen-01.diff", "secret-01.diff", "stale-number-01.diff"),
) -> list[dict[str, str]]:
    """Load 2-3 real failure few-shot diffs from `$SNAPSHOT/tests/bad/`."""
    if limit <= 0:
        return []
    bad_dir = Path(snapshot_root) / "tests" / "bad"
    if not bad_dir.is_dir():
        return []

    chosen: list[Path] = []
    seen: set[str] = set()
    for name in preferred:
        cand = bad_dir / name
        if cand.is_file() and cand.name not in seen:
            chosen.append(cand)
            seen.add(cand.name)
            if len(chosen) >= limit:
                break

    if len(chosen) < limit:
        for cand in sorted(bad_dir.glob("*.diff")):
            if cand.is_file() and cand.name not in seen:
                chosen.append(cand)
                seen.add(cand.name)
                if len(chosen) >= limit:
                    break

    fewshots: list[dict[str, str]] = []
    for path in chosen[:limit]:
        fewshots.append(
            {
                "name": path.name,
                "path": f"tests/bad/{path.name}",
                "diff": path.read_text(encoding="utf-8", errors="replace"),
            }
        )
    return fewshots


def prepare_seal_rubric(
    *,
    snapshot_root: Path,
    diff_path: Path,
    t1_evidence_path: Path,
    out_path: Path,
    timeout: int = 20,
) -> dict[str, Any]:
    """Run `$SNAPSHOT/scripts/critique.py t2-prepare` under `python3 -I` with `shell=False`."""
    snap = Path(snapshot_root).resolve()
    critique_script = snap / "scripts" / "critique.py"
    out = Path(out_path)
    cmd = [
        sys.executable,
        "-I",
        str(critique_script),
        "t2-prepare",
        "--repo",
        str(snap),
        "--diff",
        str(diff_path),
        "--t1-evidence",
        str(t1_evidence_path),
        "--out",
        str(out),
    ]
    try:
        proc = subprocess.run(
            cmd,
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        stderr_txt = exc.stderr.decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "TIMEOUT")
        return {
            "ok": False,
            "returncode": 124,
            "out_path": str(out),
            "rubric_text": "",
            "stderr": stderr_txt,
        }
    except (OSError, subprocess.SubprocessError) as exc:
        return {
            "ok": False,
            "returncode": -1,
            "out_path": str(out),
            "rubric_text": "",
            "stderr": str(exc),
        }

    rubric_text = ""
    if out.is_file():
        rubric_text = out.read_text(encoding="utf-8", errors="replace")

    return {
        "ok": proc.returncode == 0 and out.is_file(),
        "returncode": proc.returncode,
        "out_path": str(out),
        "rubric_text": rubric_text,
        "stderr": proc.stderr or "",
    }


def _validate_loopback_endpoint(local_endpoint: str) -> str:
    endpoint = local_endpoint.strip()
    parsed = urllib.parse.urlparse(endpoint)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError(f"Unsupported local_endpoint scheme: {parsed.scheme!r}")
    host = (parsed.hostname or "").lower()
    if host not in _LOOPBACK_HOSTS:
        raise ValueError(
            f"Non-loopback endpoint rejected under $0 Spend Cap: {endpoint!r}"
        )
    return endpoint


def _validate_repro_cmds(raw_cmds: Any) -> list[list[str]]:
    if raw_cmds is None:
        return []
    if not isinstance(raw_cmds, list):
        raise ValueError("repro_cmds must be a list of argv lists")
    validated: list[list[str]] = []
    for item in raw_cmds:
        if not isinstance(item, list) or not item or not all(isinstance(arg, str) and arg for arg in item):
            raise ValueError("Each repro_cmd must be a non-empty list of non-empty strings")
        validated.append(list(item))
    return validated


def _extract_text_from_payload_source(payload: dict[str, Any], text_key: str, path_key: str) -> str:
    if isinstance(payload.get(text_key), str):
        return payload[text_key]
    raw_path = payload.get(path_key)
    if isinstance(raw_path, (str, Path)) and str(raw_path).strip():
        candidate = Path(raw_path)
        if candidate.is_file():
            return candidate.read_text(encoding="utf-8", errors="replace")
    return ""


def _build_seal_packet(
    *,
    snapshot_root: Path,
    payload: dict[str, Any],
    timeout: int,
) -> tuple[dict[str, Any], int, bool]:
    diff_text = _extract_text_from_payload_source(payload, "diff", "diff_path")
    t1_text = _extract_text_from_payload_source(payload, "t1_evidence", "t1_evidence_path")
    fewshots = load_seal_fewshots(snapshot_root, limit=3)

    rubric_items: list[str] = []
    rubric_prepared = False
    with tempfile.TemporaryDirectory(prefix="cipher-seal-t2-") as tmp_str:
        tmp_dir = Path(tmp_str)
        diff_file = tmp_dir / "diff.patch"
        t1_file = tmp_dir / "t1_evidence.txt"
        out_file = tmp_dir / "t2_packet.json"
        diff_file.write_text(diff_text, encoding="utf-8")
        t1_file.write_text(t1_text, encoding="utf-8")

        prep = prepare_seal_rubric(
            snapshot_root=snapshot_root,
            diff_path=diff_file,
            t1_evidence_path=t1_file,
            out_path=out_file,
            timeout=timeout,
        )
        if prep["ok"] and prep["rubric_text"]:
            try:
                parsed_packet = json.loads(prep["rubric_text"])
                if isinstance(parsed_packet, dict):
                    raw_rubric = parsed_packet.get("rubric", [])
                    if isinstance(raw_rubric, list):
                        rubric_items = [str(item) for item in raw_rubric]
                    rubric_prepared = True
            except json.JSONDecodeError:
                rubric_prepared = False

    isolated_packet = {
        "role": "evaluator",
        "read_only_tools": True,
        "allowed_tools": ["read_file_lines", "rg_search"],
        "forbidden_tools": ["Edit", "Write", "git_commit", "git_push"],
        "diff": diff_text,
        "t1_evidence": t1_text,
        "rubric": rubric_items,
        "fewshots": fewshots,
    }
    return isolated_packet, len(fewshots), rubric_prepared


def _parse_local_http_response(raw_obj: Any) -> dict[str, Any]:
    if isinstance(raw_obj, dict):
        data = raw_obj
    else:
        if hasattr(raw_obj, "__enter__") and hasattr(raw_obj, "__exit__"):
            with raw_obj as fh:
                raw_bytes = fh.read()
        elif hasattr(raw_obj, "read"):
            raw_bytes = raw_obj.read()
        elif isinstance(raw_obj, (bytes, bytearray)):
            raw_bytes = bytes(raw_obj)
        elif isinstance(raw_obj, str):
            raw_bytes = raw_obj.encode("utf-8")
        else:
            raise ValueError("Unsupported HTTP response object")
        text = raw_bytes.decode("utf-8", errors="replace") if isinstance(raw_bytes, (bytes, bytearray)) else str(raw_bytes)
        data = json.loads(text)

    if not isinstance(data, dict):
        raise ValueError("Local backend response must be a JSON object")

    choices = data.get("choices")
    if isinstance(choices, list) and choices:
        first = choices[0]
        if isinstance(first, dict):
            msg = first.get("message")
            if isinstance(msg, dict) and isinstance(msg.get("content"), str):
                content_obj = json.loads(msg["content"])
                if isinstance(content_obj, dict):
                    return content_obj
    return data


def _invoke_local_openai_compat(
    *,
    endpoint: str,
    request_packet: dict[str, Any],
    http_opener: Callable[..., Any] | None,
    timeout: int,
) -> tuple[dict[str, Any] | None, bool]:
    body_bytes = json.dumps(
        {
            "model": "local",
            "temperature": 0,
            "messages": [
                {
                    "role": "user",
                    "content": json.dumps(request_packet, ensure_ascii=False),
                }
            ],
        },
        ensure_ascii=False,
    ).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=body_bytes,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        if http_opener is None:
            raw_resp = urllib.request.urlopen(req, timeout=timeout)
        elif hasattr(http_opener, "open"):
            raw_resp = http_opener.open(req, timeout=timeout)
        else:
            raw_resp = http_opener(req, timeout=timeout)
        parsed = _parse_local_http_response(raw_resp)
        return parsed, False
    except (
        OSError,
        urllib.error.URLError,
        urllib.error.HTTPError,
        TimeoutError,
        ValueError,
        json.JSONDecodeError,
    ):
        return None, True


def _cap_summary(text: str) -> str:
    if len(text) <= MAX_SUMMARY_CHARS:
        return text
    if MAX_SUMMARY_CHARS <= 3:
        return text[:MAX_SUMMARY_CHARS]
    return text[: MAX_SUMMARY_CHARS - 3] + "..."


def _yaml_scalar(val: str) -> str:
    return json.dumps(str(val), ensure_ascii=False)


def _render_artifact_markdown(
    *,
    sub_id: str,
    role: str,
    run_id: str,
    taint_state: str,
    status: str,
    critic_verdict: str,
    inference_backend: str,
    summary: str,
    body_text: str,
    repro_cmds: list[list[str]],
    source_ids: list[str],
    fewshots_loaded: int,
    rubric_prepared: bool,
) -> str:
    lines = [
        "---",
        f"sub_id: {_yaml_scalar(sub_id)}",
        f"role: {_yaml_scalar(role)}",
        f"run_id: {_yaml_scalar(run_id)}",
        f"taint_state: {_yaml_scalar(taint_state)}",
        f"status: {_yaml_scalar(status)}",
        f"critic_verdict: {_yaml_scalar(critic_verdict)}",
        f"driver: {_yaml_scalar(SUPPORTED_DRIVER)}",
        f"inference_backend: {_yaml_scalar(inference_backend)}",
        "read_only_tools: true",
        "---",
        "",
        f"# Sidechat Artifact: {sub_id}",
        "",
        f"- **role:** `{role}`",
        f"- **status:** `{status}`",
        f"- **critic_verdict:** `{critic_verdict}`",
        f"- **taint_state:** `{taint_state}`",
        f"- **fewshots_loaded:** `{fewshots_loaded}`",
        f"- **rubric_prepared:** `{str(rubric_prepared).lower()}`",
        "",
        "## Summary",
        "",
        summary or "(empty)",
        "",
    ]
    if body_text and body_text != summary:
        lines.extend(["## Details", "", body_text, ""])
    if repro_cmds:
        lines.extend(["## Reproduction Commands", "", "```json", json.dumps(repro_cmds, indent=2, ensure_ascii=False), "```", ""])
    if source_ids:
        lines.extend(["## Source IDs", ""])
        for sid in source_ids:
            lines.append(f"- `{sid}`")
        lines.append("")
    return "\n".join(lines)


def dispatch_sidechat(
    *,
    role: str,
    tier: str,
    run_id: str,
    workspace: Path,
    state_home: Path,
    snapshot_root: Path | None = None,
    driver: str = "cli_subproc",
    inference_backend: str = "replay_stub",
    active_count: int = 0,
    payload: dict[str, Any] | None = None,
    sub_taint: str = "clean",
    replay_response: dict[str, Any] | None = None,
    local_endpoint: str | None = None,
    http_opener: Callable[..., Any] | None = None,
    timeout: int = 15,
) -> dict[str, Any]:
    """Dispatch a single bounded `cli_subproc` sidechat with host-enforced isolation & taint."""
    safe_run_id = io_safe.validate_run_id(run_id)

    if driver != SUPPORTED_DRIVER:
        raise ValueError(f"Unsupported sidechat driver {driver!r}; only {SUPPORTED_DRIVER!r} is enabled in v1")

    if inference_backend not in VALID_BACKENDS:
        raise ValueError(f"Invalid inference_backend {inference_backend!r}; expected one of {VALID_BACKENDS}")

    tier_norm = str(tier).strip().upper()
    if tier_norm in ("R0", "R1"):
        raise ValueError(f"Sidechat ceiling is 0 on tier {tier_norm}")
    if tier_norm != "R2":
        raise ValueError(f"Unsupported tier {tier!r} for sidechat dispatch")

    if active_count < 0 or active_count >= MAX_ACTIVE_SIDECHATS:
        raise ValueError(
            f"Active sidechat count {active_count} exceeds v1 ceiling MAX_ACTIVE_SIDECHATS={MAX_ACTIVE_SIDECHATS}"
        )

    if role not in VALID_ROLES:
        raise ValueError(f"Invalid sidechat role {role!r}; expected one of {VALID_ROLES}")

    ws = Path(workspace)
    home = Path(state_home)
    snap = Path(snapshot_root).resolve() if snapshot_root is not None else SNAPSHOT_ROOT
    raw_payload = dict(payload) if isinstance(payload, dict) else {}

    validated_endpoint: str | None = None
    if inference_backend == "local_openai_compat" and local_endpoint is not None and local_endpoint.strip():
        validated_endpoint = _validate_loopback_endpoint(local_endpoint)

    is_evaluator = role in EVALUATOR_ROLES
    fewshots_loaded = 0
    rubric_prepared = False
    if is_evaluator:
        sanitized_payload = _strip_reasoning_fields(raw_payload)
        request_packet, fewshots_loaded, rubric_prepared = _build_seal_packet(
            snapshot_root=snap,
            payload=sanitized_payload,
            timeout=timeout,
        )
    else:
        request_packet = {
            "role": role,
            "read_only_tools": True,
            "payload": raw_payload,
        }

    backend_skipped = False
    raw_response: dict[str, Any]
    if inference_backend == "replay_stub":
        if replay_response is None:
            raw_response = {
                "status": "NO-OBJECTION" if is_evaluator else "OK",
                "summary": f"Deterministic replay_stub response for {role}.",
                "repro_cmds": [],
                "source_ids": [],
            }
        else:
            raw_response = dict(replay_response)
    else:
        if validated_endpoint is None:
            backend_skipped = True
            raw_response = {}
        else:
            parsed_resp, failed = _invoke_local_openai_compat(
                endpoint=validated_endpoint,
                request_packet=request_packet,
                http_opener=http_opener,
                timeout=timeout,
            )
            if failed or parsed_resp is None:
                backend_skipped = True
                raw_response = {}
            else:
                raw_response = parsed_resp

    # Scrub sub-agent response before any serialization/persistence.
    scrubbed_resp = scrubber.scrub_obj(raw_response)
    if not isinstance(scrubbed_resp, dict):
        scrubbed_resp = {}

    if backend_skipped:
        status = "SKIPPED"
        critic_verdict = "T2=skipped-no-backend"
        summary_raw = "Live local_openai_compat backend unreachable or unconfigured; T2=skipped-no-backend."
        body_raw = summary_raw
        repro_cmds: list[list[str]] = []
        source_ids: list[str] = []
    else:
        raw_status = str(scrubbed_resp.get("status", "NO-OBJECTION" if is_evaluator else "OK")).strip().upper()
        repro_cmds = _validate_repro_cmds(scrubbed_resp.get("repro_cmds", []))
        raw_sources = scrubbed_resp.get("source_ids", [])
        source_ids = [str(s) for s in raw_sources] if isinstance(raw_sources, list) else []

        if is_evaluator:
            if raw_status == "REJECT":
                if not repro_cmds:
                    raise ValueError("Seal REJECT verdict requires non-empty repro_cmds (list of argv list)")
                status = "REJECT"
            elif raw_status in ("NO-OBJECTION", "PASS", "APPROVE", "OK"):
                status = "NO-OBJECTION"
            elif raw_status == "SKIPPED":
                status = "SKIPPED"
            else:
                raise ValueError(f"Unsupported Seal verdict status {raw_status!r}")
            critic_verdict = "T2=skipped-no-backend" if status == "SKIPPED" else status
        else:
            status = raw_status or "OK"
            critic_verdict = str(scrubbed_resp.get("critic_verdict", status))

        summary_raw = str(scrubbed_resp.get("summary", ""))
        body_raw = str(scrubbed_resp.get("body", scrubbed_resp.get("details", summary_raw)))

    summary_capped = _cap_summary(scrubber.scrub_text(summary_raw))
    body_clean = scrubber.scrub_text(body_raw)

    sub_id = f"sub_{safe_run_id}_{role}"
    bpath = home / "runs" / safe_run_id / "diff_baseline.json"
    can_refresh_baseline = (ws / ".git").is_dir() or bpath.is_file()

    with io_safe.run_state_lock(home, safe_run_id) as lock_path:
        parent_taint = home_resolver.read_taint(home, safe_run_id)
        auth_taint = compute_authoritative_taint(parent_taint, sub_taint)

        if auth_taint == TAINT_EXTERNAL and parent_taint != TAINT_EXTERNAL:
            home_resolver.raise_taint(
                home,
                safe_run_id,
                workspace=ws,
                reason=f"sidechat_{role}_tainted",
                source=sub_id,
                refresh_baseline_cb=None if can_refresh_baseline else (lambda: None),
            )

        bucket = "tainted" if auth_taint == TAINT_EXTERNAL else "clean"
        artifact_rel = f".muse-cipher/artifacts/{bucket}/sub_{safe_run_id}_{role}.md"
        artifact_abs = ws / artifact_rel

        md_text = _render_artifact_markdown(
            sub_id=sub_id,
            role=role,
            run_id=safe_run_id,
            taint_state=auth_taint,
            status=status,
            critic_verdict=critic_verdict,
            inference_backend=inference_backend,
            summary=summary_capped,
            body_text=body_clean,
            repro_cmds=repro_cmds,
            source_ids=source_ids,
            fewshots_loaded=fewshots_loaded,
            rubric_prepared=rubric_prepared,
        )
        io_safe.atomic_write_text(artifact_abs, md_text, mode=0o600, lock_path=lock_path)

        if can_refresh_baseline:
            diff_guard.refresh_diff_baseline(ws, home, safe_run_id, hold_lock=False)

    return {
        "sub_id": sub_id,
        "role": role,
        "status": status,
        "critic_verdict": critic_verdict,
        "taint_state": auth_taint,
        "artifact_path": artifact_rel,
        "summary": summary_capped,
        "repro_cmds": repro_cmds,
        "source_ids": source_ids,
        "fewshots_loaded": fewshots_loaded,
        "rubric_prepared": rubric_prepared,
    }
