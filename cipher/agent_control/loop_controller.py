#!/usr/bin/env python3
"""Gated 2-Pass Loop Controller, Halting Watchdog, Stateful Loop-Breaker, and Empty-Turn Recovery."""

from __future__ import annotations

import copy
import datetime
import hashlib
import json
import math
import os
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Any, Mapping

SNAPSHOT_ROOT = next(
    p
    for p in Path(__file__).resolve().parents
    if (p / "cipher" / "__init__.py").is_file() and (p / "config").is_dir()
)
sys.path = [str(SNAPSHOT_ROOT)] + [
    p for p in sys.path if p and p != str(SNAPSHOT_ROOT)
]

from cipher.action_interface import scrubber  # noqa: E402
from cipher.context_state import state_store  # noqa: E402
from cipher.context_state.home_resolver import read_taint  # noqa: E402
from cipher.context_state.io_safe import (  # noqa: E402
    atomic_write_json,
    run_state_lock,
    validate_run_id,
)
from cipher.verification import diff_guard  # noqa: E402

MAX_PLAN_TOKENS = 300
MAX_PLAN_ITERATIONS = 20
MAX_DIFF_STAT_CHARS = 2000
MAX_DIFF_HUNK_CHARS = 8000
MAX_RECENT_TOOL_SIGS = 24

COMPACT_EMPTY_RETRY_PROMPT = (
    "Previous turn was empty. Reply concisely with either exactly ONE concrete tool call or ABSTAIN with reason."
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


def _utc_now_iso() -> str:
    return (
        datetime.datetime.now(datetime.timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _strip_raw_cot_keys(obj: Any) -> Any:
    if isinstance(obj, Mapping):
        return {
            k: _strip_raw_cot_keys(v)
            for k, v in obj.items()
            if str(k).strip().lower() not in _RAW_COT_KEYS
        }
    if isinstance(obj, list):
        return [_strip_raw_cot_keys(v) for v in obj]
    return obj


def _estimate_tokens(text: str) -> int:
    if not text:
        return 0
    return math.ceil(len(text) / 4)


def validate_plan_block(plan: dict[str, Any], *, max_tokens: int = MAX_PLAN_TOKENS) -> dict[str, Any]:
    """Validate an R2 Plan-Before-You-Think block and enforce the <=300 token budget."""
    if not _is_int(max_tokens) or max_tokens < 1:
        raise ValueError("max_tokens must be a positive integer")
    if not isinstance(plan, Mapping):
        raise ValueError("plan must be a JSON object")

    plan_copy = copy.deepcopy(dict(plan))

    task_type = plan_copy.get("task_type")
    if not isinstance(task_type, str) or task_type not in state_store.VALID_TASK_TYPES:
        raise ValueError(
            f"plan.task_type must be one of {sorted(state_store.VALID_TASK_TYPES)}"
        )

    steps = plan_copy.get("steps")
    if not isinstance(steps, list) or len(steps) < 1:
        raise ValueError("plan.steps must be a non-empty list of strings")
    for idx, step in enumerate(steps):
        if not isinstance(step, str) or not step.strip():
            raise ValueError(f"plan.steps[{idx}] must be a non-empty string")

    verify_cmd = plan_copy.get("verify_cmd")
    if not isinstance(verify_cmd, list) or len(verify_cmd) < 1:
        raise ValueError("plan.verify_cmd must be a non-empty list of strings")
    for idx, tok in enumerate(verify_cmd):
        if not isinstance(tok, str) or not tok.strip():
            raise ValueError(f"plan.verify_cmd[{idx}] must be a non-empty string")

    max_iterations = plan_copy.get("max_iterations")
    if not _is_int(max_iterations) or max_iterations < 1 or max_iterations > MAX_PLAN_ITERATIONS:
        raise ValueError(
            f"plan.max_iterations must be an integer between 1 and {MAX_PLAN_ITERATIONS}"
        )

    serialized = json.dumps(plan_copy, ensure_ascii=False, sort_keys=True)
    est_tokens = _estimate_tokens(serialized)
    if est_tokens > max_tokens:
        raise ValueError(
            f"plan block exceeds max_tokens={max_tokens} (estimated {est_tokens} tokens)"
        )

    clean_plan = _strip_raw_cot_keys(plan_copy)
    return dict(clean_plan)


def _run_hardened_git(workspace: Path, *args: str) -> subprocess.CompletedProcess[str]:
    cmd = ["git", *diff_guard.HARDENED_GIT_FLAGS, "-C", str(workspace), *args]
    return subprocess.run(
        cmd,
        shell=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


def _truncate_head(text: str, max_chars: int) -> str:
    if max_chars <= 0 or len(text) <= max_chars:
        return text if max_chars > 0 else ""
    marker = "\n...[truncated]"
    keep = max(0, max_chars - len(marker))
    return text[:keep] + marker


def _truncate_tail(text: str, max_chars: int) -> str:
    if max_chars <= 0:
        return ""
    if len(text) <= max_chars:
        return text
    return text[-max_chars:]


def build_pass2_state_delta(
    *,
    workspace: Path,
    plan: dict[str, Any],
    verifier_error: str,
    max_error_chars: int = 500,
    max_dead_ends: int = 10,
) -> dict[str, Any]:
    """Build Pass 2 context containing ONLY structured state-delta (zero Pass 1 CoT/transcript)."""
    if not _is_int(max_error_chars) or max_error_chars < 0:
        raise ValueError("max_error_chars must be a non-negative integer")
    if not _is_int(max_dead_ends) or max_dead_ends < 0:
        raise ValueError("max_dead_ends must be a non-negative integer")

    ws = Path(workspace)
    clean_plan_input = _strip_raw_cot_keys(copy.deepcopy(dict(plan))) if isinstance(plan, Mapping) else plan
    validated_plan = validate_plan_block(clean_plan_input)
    scrubbed_plan = scrubber.scrub_obj(validated_plan)

    task_spec_path = state_store.state_dir(ws) / "task_spec.json"
    if task_spec_path.is_file() or task_spec_path.is_symlink():
        raw_spec = state_store.read_state_file(ws, "task_spec.json")
        task_spec: dict[str, Any] | None = scrubber.scrub_obj(_strip_raw_cot_keys(raw_spec))
    else:
        task_spec = None

    raw_dead_ends = state_store.read_dead_ends(ws, limit=max_dead_ends)
    dead_ends = [scrubber.scrub_obj(_strip_raw_cot_keys(entry)) for entry in raw_dead_ends]

    git_diff_stat = ""
    diff_hunk = ""
    if (ws / ".git").exists():
        head_proc = _run_hardened_git(ws, "rev-parse", "--verify", "HEAD")
        diff_target = ["HEAD"] if head_proc.returncode == 0 else []

        stat_proc = _run_hardened_git(ws, "diff", "--no-ext-diff", "--stat", *diff_target)
        if stat_proc.returncode != 0:
            raise RuntimeError(
                f"git diff --stat failed: {(stat_proc.stderr or stat_proc.stdout).strip()}"
            )
        git_diff_stat = _truncate_head(
            scrubber.scrub_text(stat_proc.stdout.strip()),
            MAX_DIFF_STAT_CHARS,
        )

        hunk_proc = _run_hardened_git(ws, "diff", "--no-ext-diff", "--unified=3", *diff_target)
        if hunk_proc.returncode != 0:
            raise RuntimeError(
                f"git diff failed: {(hunk_proc.stderr or hunk_proc.stdout).strip()}"
            )
        diff_hunk = _truncate_head(
            scrubber.scrub_text(hunk_proc.stdout),
            MAX_DIFF_HUNK_CHARS,
        )

    scrubbed_error = scrubber.scrub_text(str(verifier_error or ""))
    verifier_error_tail = _truncate_tail(scrubbed_error, max_error_chars)

    return {
        "task_spec": task_spec,
        "plan": scrubbed_plan,
        "git_diff_stat": git_diff_stat,
        "diff_hunk": diff_hunk,
        "verifier_error_tail": verifier_error_tail,
        "dead_ends": dead_ends,
    }


def _loop_state_path(state_home: Path, safe_run_id: str) -> Path:
    return state_home / "runs" / safe_run_id / "loop_state.json"


def _load_loop_state_unlocked(state_home: Path, safe_run_id: str) -> dict[str, Any]:
    path = _loop_state_path(state_home, safe_run_id)
    default_state: dict[str, Any] = {
        "run_id": safe_run_id,
        "no_progress_streak": 0,
        "no_progress_tool_sigs": [],
        "consecutive_failures": 0,
        "fingerprint_counts": {},
        "empty_retries": 0,
        "last_error_sig": "",
        "last_fingerprint": "",
        "updated_at": _utc_now_iso(),
    }
    if not path.is_file():
        return default_state
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, json.JSONDecodeError):
        return default_state
    if not isinstance(loaded, dict):
        return default_state
    merged = dict(default_state)
    merged.update(loaded)
    if not isinstance(merged.get("no_progress_tool_sigs"), list):
        merged["no_progress_tool_sigs"] = []
    if not isinstance(merged.get("fingerprint_counts"), dict):
        merged["fingerprint_counts"] = {}
    return merged


def _save_loop_state_unlocked(
    state_home: Path,
    safe_run_id: str,
    state: dict[str, Any],
    lock_path: Path,
) -> None:
    state["updated_at"] = _utc_now_iso()
    atomic_write_json(
        _loop_state_path(state_home, safe_run_id),
        state,
        mode=0o600,
        lock_path=lock_path,
    )


def _tool_turn_sig(tool_name: str, args: Mapping[str, Any]) -> str:
    canonical_args = json.dumps(dict(args), sort_keys=True, ensure_ascii=False)
    payload = f"{tool_name}\0{canonical_args}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def _has_ngram_repetition(sigs: list[str], max_identical_tool_ngram: int) -> bool:
    if max_identical_tool_ngram < 2:
        return False
    if len(sigs) >= max_identical_tool_ngram:
        tail_1 = sigs[-max_identical_tool_ngram:]
        if len(set(tail_1)) == 1:
            return True
    needed_2 = 2 * max_identical_tool_ngram
    if len(sigs) >= needed_2:
        pair = sigs[-2:]
        if pair[0] != pair[1] and sigs[-needed_2:] == pair * max_identical_tool_ngram:
            return True
    return False


def record_turn(
    *,
    state_home: Path,
    run_id: str,
    tool_name: str,
    args: dict[str, Any],
    progress_delta: int,
    max_no_progress_turns: int = 3,
    max_identical_tool_ngram: int = 2,
) -> dict[str, Any]:
    """Track consecutive no-progress turns and N-gram tool-call repetition under run_state_lock."""
    safe_run_id = validate_run_id(run_id)
    if not isinstance(tool_name, str) or not tool_name.strip():
        raise ValueError("tool_name must be a non-empty string")
    if not isinstance(args, Mapping):
        raise ValueError("args must be a mapping")
    if not _is_int(progress_delta) or progress_delta < 0:
        raise ValueError("progress_delta must be a non-negative integer")
    if not _is_int(max_no_progress_turns) or max_no_progress_turns < 1:
        raise ValueError("max_no_progress_turns must be >= 1")
    if not _is_int(max_identical_tool_ngram) or max_identical_tool_ngram < 2:
        raise ValueError("max_identical_tool_ngram must be >= 2")

    home = Path(state_home)
    sig = _tool_turn_sig(tool_name.strip(), args)

    with run_state_lock(home, safe_run_id) as lock_path:
        state = _load_loop_state_unlocked(home, safe_run_id)

        if progress_delta > 0:
            state["no_progress_streak"] = 0
            state["no_progress_tool_sigs"] = []
            _save_loop_state_unlocked(home, safe_run_id, state, lock_path)
            return {
                "halt": False,
                "reason": None,
                "no_progress_streak": 0,
                "ngram_match": False,
            }

        streak = int(state.get("no_progress_streak", 0)) + 1
        sigs = [str(s) for s in state.get("no_progress_tool_sigs", [])]
        sigs.append(sig)
        if len(sigs) > MAX_RECENT_TOOL_SIGS:
            sigs = sigs[-MAX_RECENT_TOOL_SIGS:]

        state["no_progress_streak"] = streak
        state["no_progress_tool_sigs"] = sigs
        _save_loop_state_unlocked(home, safe_run_id, state, lock_path)

        ngram_match = _has_ngram_repetition(sigs, max_identical_tool_ngram)
        if ngram_match:
            return {
                "halt": True,
                "reason": "watchdog_tool_ngram_repetition",
                "no_progress_streak": streak,
                "ngram_match": True,
            }
        if streak >= max_no_progress_turns:
            return {
                "halt": True,
                "reason": "watchdog_no_progress_3_turns",
                "no_progress_streak": streak,
                "ngram_match": False,
            }
        return {
            "halt": False,
            "reason": None,
            "no_progress_streak": streak,
            "ngram_match": False,
        }


class HaltingWatchdog:
    """Stateful Halting Watchdog bound to `$STATE_HOME/runs/<run_id>/loop_state.json`."""

    def __init__(
        self,
        *,
        state_home: Path,
        run_id: str,
        max_no_progress_turns: int = 3,
        max_identical_tool_ngram: int = 2,
    ) -> None:
        self.state_home = Path(state_home)
        self.run_id = validate_run_id(run_id)
        self.max_no_progress_turns = max_no_progress_turns
        self.max_identical_tool_ngram = max_identical_tool_ngram

    def record_turn(
        self,
        *,
        tool_name: str,
        args: dict[str, Any],
        progress_delta: int,
    ) -> dict[str, Any]:
        return record_turn(
            state_home=self.state_home,
            run_id=self.run_id,
            tool_name=tool_name,
            args=args,
            progress_delta=progress_delta,
            max_no_progress_turns=self.max_no_progress_turns,
            max_identical_tool_ngram=self.max_identical_tool_ngram,
        )


def _normalize_error_sig(error_sig: str) -> str:
    cleaned = scrubber.scrub_text(str(error_sig or "")).replace("\r", " ").replace("\n", " ").strip()
    if not cleaned.startswith("ERROR:"):
        cleaned = f"ERROR: {cleaned}" if cleaned else "ERROR: unknown"
    if len(cleaned) > state_store.MAX_ERROR_SIG_CHARS:
        cleaned = cleaned[: state_store.MAX_ERROR_SIG_CHARS]
    return cleaned


def _compute_failure_fingerprint(
    tool_name: str,
    args: Mapping[str, Any],
    normalized_error_sig: str,
) -> str:
    args_json = json.dumps(dict(args), sort_keys=True, ensure_ascii=False)
    raw = f"{tool_name}\0{args_json}\0{normalized_error_sig}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]


def _normalize_target_rel(ws: Path, raw_path: str) -> str:
    rel_text = str(raw_path).strip().replace("\\", "/")
    if not rel_text:
        raise ValueError("Empty path in target_files")
    ws_resolved = ws.resolve()
    cand = (ws / rel_text).resolve() if not Path(rel_text).is_absolute() else Path(rel_text).resolve()
    try:
        rel = cand.relative_to(ws_resolved).as_posix()
    except ValueError as exc:
        raise ValueError(f"target_files path escapes workspace: {raw_path!r}") from exc
    if not rel or rel == ".":
        raise ValueError(f"Invalid target_files path: {raw_path!r}")
    top = rel.split("/", 1)[0]
    if top in {".git", ".muse-cipher", ".tmp"}:
        raise ValueError(f"Refusing to revert protected runtime directory: {rel!r}")
    return rel


def _unlink_path(target: Path) -> None:
    if target.is_symlink() or target.is_file():
        target.unlink()
    elif target.is_dir():
        shutil.rmtree(target)


def _deterministic_revert(
    ws: Path,
    home: Path,
    safe_run_id: str,
    target_files: list[str] | None,
) -> list[str]:
    baseline_path = home / "runs" / safe_run_id / "diff_baseline.json"
    allowlist: set[str] = set()
    if baseline_path.is_file():
        baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
        allowlist = set(baseline.get("untracked_allowlist", []))
        # Restore .git/{config,hooks/**,info/exclude} BEFORE running any git command.
        diff_guard._restore_git_meta(ws, baseline.get("git_meta", {}))

    if not (ws / ".git").exists():
        reverted_non_git: list[str] = []
        if target_files:
            for raw_rel in target_files:
                rel = _normalize_target_rel(ws, raw_rel)
                target = ws / rel
                if target.exists() or target.is_symlink():
                    _unlink_path(target)
                    reverted_non_git.append(rel)
        return sorted(set(reverted_non_git))

    status_proc = _run_hardened_git(ws, "status", "--porcelain=v1", "-z", "-uall")
    if status_proc.returncode != 0:
        raise RuntimeError(
            f"git status failed: {(status_proc.stderr or status_proc.stdout).strip()}"
        )

    status_map: dict[str, tuple[str, str | None]] = {}
    for xy, path, orig_path in diff_guard._parse_porcelain_z(status_proc.stdout):
        status_map[path] = (xy, orig_path)

    reverted: list[str] = []

    if target_files:
        norm_targets = [_normalize_target_rel(ws, p) for p in target_files]
        for rel in norm_targets:
            entry = status_map.get(rel)
            if entry is not None:
                xy, orig_path = entry
                if xy == "??":
                    _unlink_path(ws / rel)
                    reverted.append(rel)
                elif xy[0] == "A":
                    reset_proc = _run_hardened_git(ws, "reset", "-q", "HEAD", "--", rel)
                    if reset_proc.returncode != 0:
                        raise RuntimeError(
                            f"git reset failed for {rel}: {(reset_proc.stderr or reset_proc.stdout).strip()}"
                        )
                    _unlink_path(ws / rel)
                    reverted.append(rel)
                elif xy[0] == "R" and orig_path:
                    reset_proc = _run_hardened_git(ws, "reset", "-q", "HEAD", "--", rel, orig_path)
                    if reset_proc.returncode != 0:
                        raise RuntimeError(
                            f"git reset failed for {rel}: {(reset_proc.stderr or reset_proc.stdout).strip()}"
                        )
                    _unlink_path(ws / rel)
                    co_proc = _run_hardened_git(ws, "checkout", "--", orig_path)
                    if co_proc.returncode != 0:
                        raise RuntimeError(
                            f"git checkout failed for {orig_path}: {(co_proc.stderr or co_proc.stdout).strip()}"
                        )
                    reverted.extend([rel, orig_path])
                else:
                    if xy[0] not in (" ", "?"):
                        reset_proc = _run_hardened_git(ws, "reset", "-q", "HEAD", "--", rel)
                        if reset_proc.returncode != 0:
                            raise RuntimeError(
                                f"git reset failed for {rel}: {(reset_proc.stderr or reset_proc.stdout).strip()}"
                            )
                    co_proc = _run_hardened_git(ws, "checkout", "--", rel)
                    if co_proc.returncode != 0:
                        raise RuntimeError(
                            f"git checkout failed for {rel}: {(co_proc.stderr or co_proc.stdout).strip()}"
                        )
                    reverted.append(rel)
            else:
                ls_proc = _run_hardened_git(ws, "ls-files", "--error-unmatch", "--", rel)
                if ls_proc.returncode == 0:
                    co_proc = _run_hardened_git(ws, "checkout", "--", rel)
                    if co_proc.returncode != 0:
                        raise RuntimeError(
                            f"git checkout failed for {rel}: {(co_proc.stderr or co_proc.stdout).strip()}"
                        )
                    reverted.append(rel)
                else:
                    target = ws / rel
                    if target.exists() or target.is_symlink():
                        _unlink_path(target)
                        reverted.append(rel)
    else:
        for rel, (xy, orig_path) in sorted(status_map.items()):
            top = rel.split("/", 1)[0]
            if top in {".git", ".muse-cipher"} or rel == ".tmp/run_logs" or rel.startswith(".tmp/run_logs/"):
                continue
            if xy == "??":
                if rel in allowlist:
                    continue
                _unlink_path(ws / rel)
                reverted.append(rel)
            elif xy[0] == "A":
                reset_proc = _run_hardened_git(ws, "reset", "-q", "HEAD", "--", rel)
                if reset_proc.returncode != 0:
                    raise RuntimeError(
                        f"git reset failed for {rel}: {(reset_proc.stderr or reset_proc.stdout).strip()}"
                    )
                _unlink_path(ws / rel)
                reverted.append(rel)
            elif xy[0] == "R" and orig_path:
                reset_proc = _run_hardened_git(ws, "reset", "-q", "HEAD", "--", rel, orig_path)
                if reset_proc.returncode != 0:
                    raise RuntimeError(
                        f"git reset failed for {rel}: {(reset_proc.stderr or reset_proc.stdout).strip()}"
                    )
                _unlink_path(ws / rel)
                co_proc = _run_hardened_git(ws, "checkout", "--", orig_path)
                if co_proc.returncode != 0:
                    raise RuntimeError(
                        f"git checkout failed for {orig_path}: {(co_proc.stderr or co_proc.stdout).strip()}"
                    )
                reverted.extend([rel, orig_path])
            else:
                if xy[0] not in (" ", "?"):
                    reset_proc = _run_hardened_git(ws, "reset", "-q", "HEAD", "--", rel)
                    if reset_proc.returncode != 0:
                        raise RuntimeError(
                            f"git reset failed for {rel}: {(reset_proc.stderr or reset_proc.stdout).strip()}"
                        )
                co_proc = _run_hardened_git(ws, "checkout", "--", rel)
                if co_proc.returncode != 0:
                    raise RuntimeError(
                        f"git checkout failed for {rel}: {(co_proc.stderr or co_proc.stdout).strip()}"
                    )
                reverted.append(rel)

    return sorted(set(reverted))


def record_failure_and_check_breaker(
    *,
    workspace: Path,
    state_home: Path,
    run_id: str,
    task_id: str,
    tool_name: str,
    args: dict[str, Any],
    error_sig: str,
    hypothesis: str = "",
    target_files: list[str] | None = None,
    max_same_fingerprint: int = 2,
    max_consecutive_failures: int = 3,
) -> dict[str, Any]:
    """Record a failure fingerprint and enforce 2x-block + 3x-deterministic-revert."""
    safe_run_id = validate_run_id(run_id)
    if not isinstance(task_id, str) or not task_id.strip():
        raise ValueError("task_id must be a non-empty string")
    if not isinstance(tool_name, str) or not tool_name.strip():
        raise ValueError("tool_name must be a non-empty string")
    if not isinstance(args, Mapping):
        raise ValueError("args must be a mapping")
    if not _is_int(max_same_fingerprint) or max_same_fingerprint < 2:
        raise ValueError("max_same_fingerprint must be >= 2")
    if not _is_int(max_consecutive_failures) or max_consecutive_failures < 1:
        raise ValueError("max_consecutive_failures must be >= 1")

    ws = Path(workspace)
    home = Path(state_home)
    norm_error = _normalize_error_sig(error_sig)
    fp = _compute_failure_fingerprint(tool_name.strip(), args, norm_error)

    scrubbed_hypothesis = scrubber.scrub_text(str(hypothesis or "")).strip()
    if not scrubbed_hypothesis:
        scrubbed_hypothesis = f"{tool_name.strip()} failed ({fp})"

    with run_state_lock(home, safe_run_id) as lock_path:
        state = _load_loop_state_unlocked(home, safe_run_id)
        consecutive = int(state.get("consecutive_failures", 0)) + 1
        fp_counts = {str(k): int(v) for k, v in state.get("fingerprint_counts", {}).items()}
        same_count = fp_counts.get(fp, 0) + 1
        fp_counts[fp] = same_count

        state["consecutive_failures"] = consecutive
        state["fingerprint_counts"] = fp_counts
        state["last_error_sig"] = norm_error
        state["last_fingerprint"] = fp
        _save_loop_state_unlocked(home, safe_run_id, state, lock_path)

        taint_state = read_taint(home, safe_run_id)

        if consecutive >= max_consecutive_failures:
            reverted_files = _deterministic_revert(ws, home, safe_run_id, target_files)
            state_store.append_dead_end(
                ws,
                {
                    "ts": _utc_now_iso(),
                    "task_id": task_id.strip(),
                    "hypothesis": scrubbed_hypothesis,
                    "error_sig": norm_error,
                    "fingerprint": fp,
                    "attempt_count": consecutive,
                    "status": "reverted",
                    "taint_state": taint_state,
                },
                state_home=home,
                run_id=safe_run_id,
            )
            return {
                "action": "REVERT_AND_HALT",
                "blocked": True,
                "reverted": True,
                "halt": True,
                "reverted_files": reverted_files,
                "fingerprint": fp,
                "error_sig": norm_error,
                "same_fingerprint_count": same_count,
                "consecutive_failures": consecutive,
            }

        if same_count >= max_same_fingerprint:
            state_store.append_dead_end(
                ws,
                {
                    "ts": _utc_now_iso(),
                    "task_id": task_id.strip(),
                    "hypothesis": scrubbed_hypothesis,
                    "error_sig": norm_error,
                    "fingerprint": fp,
                    "attempt_count": same_count,
                    "status": "blocked",
                    "taint_state": taint_state,
                },
                state_home=home,
                run_id=safe_run_id,
            )
            return {
                "action": "BLOCK_FORCE_NEW_APPROACH",
                "blocked": True,
                "reverted": False,
                "halt": False,
                "reverted_files": [],
                "fingerprint": fp,
                "error_sig": norm_error,
                "same_fingerprint_count": same_count,
                "consecutive_failures": consecutive,
            }

        return {
            "action": "ALLOW_RETRY",
            "blocked": False,
            "reverted": False,
            "halt": False,
            "reverted_files": [],
            "fingerprint": fp,
            "error_sig": norm_error,
            "same_fingerprint_count": same_count,
            "consecutive_failures": consecutive,
        }


def handle_empty_turn(
    *,
    state_home: Path,
    run_id: str,
    response_text: str,
    tool_calls: list[Any],
) -> dict[str, Any]:
    """Enforce max 1x compact retry on empty turn before clean HALT."""
    safe_run_id = validate_run_id(run_id)
    if not isinstance(response_text, str):
        raise ValueError("response_text must be a string")
    if not isinstance(tool_calls, list):
        raise ValueError("tool_calls must be a list")

    home = Path(state_home)
    is_empty = not response_text.strip() and len(tool_calls) == 0

    with run_state_lock(home, safe_run_id) as lock_path:
        state = _load_loop_state_unlocked(home, safe_run_id)
        if not is_empty:
            state["empty_retries"] = 0
            _save_loop_state_unlocked(home, safe_run_id, state, lock_path)
            return {
                "action": "OK",
                "halt": False,
                "empty_retries": 0,
            }

        empty_retries = int(state.get("empty_retries", 0))
        if empty_retries == 0:
            state["empty_retries"] = 1
            _save_loop_state_unlocked(home, safe_run_id, state, lock_path)
            return {
                "action": "RETRY_COMPACT",
                "retry_prompt": COMPACT_EMPTY_RETRY_PROMPT,
                "halt": False,
                "empty_retries": 1,
            }

        state["empty_retries"] = empty_retries + 1
        _save_loop_state_unlocked(home, safe_run_id, state, lock_path)
        return {
            "action": "HALT_EMPTY_TURN",
            "halt": True,
            "empty_retries": empty_retries + 1,
        }
