"""Filesystem diff guard, .git integrity restorer, anti-shadowing, and HEAD snapshot verifier."""

from __future__ import annotations

import base64
import datetime
import fnmatch
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from typing import Any

from cipher.context_state.io_safe import (
    atomic_write_json,
    run_state_lock,
    sidecar_lock,
    validate_run_id,
)

HARDENED_GIT_FLAGS: list[str] = [
    "-c",
    "core.fsmonitor=false",
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "core.attributesFile=/dev/null",
    "-c",
    "diff.external=",
    "-c",
    "core.pager=cat",
]

_WALK_SKIP_DIRS = {".git", ".tmp", ".muse-cipher", "__pycache__", "node_modules"}
_RUNNER_TRAP_FILENAMES = {
    "conftest.py",
    "setup.cfg",
    "tox.ini",
    "sitecustomize.py",
    "usercustomize.py",
}
_HOST_THIRD_PARTY_SHADOW_NAMES = {"yaml", "pytest", "pkg_resources", "setuptools"}
_SHADOW_NAMES: frozenset[str] = frozenset(sys.stdlib_module_names) | _HOST_THIRD_PARTY_SHADOW_NAMES

_HOST_CALLED_SCRIPTS = {
    "scripts/decision_log.py",
    "scripts/route.py",
    "scripts/run_budget.py",
    "scripts/stop_cycle.py",
    "scripts/trust.py",
    "scripts/critique.py",
    "scripts/drift_check.py",
    "scripts/scorecard.py",
}

_SHA_HEX_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")


def _utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def load_protected_patterns(protected_paths_file: Path) -> list[str]:
    """Load non-empty, non-comment fnmatch patterns from protected_paths.txt."""
    pats: list[str] = []
    p = Path(protected_paths_file)
    if p.is_file():
        for line in p.read_text(encoding="utf-8").splitlines():
            s = line.strip()
            if s and not s.startswith("#"):
                pats.append(s)
    return pats


def _strip_dot_slash(rel: str) -> str:
    norm = rel
    while norm.startswith("./"):
        norm = norm[2:]
    return norm


def _match_pattern(rel: str, patterns: list[str]) -> str | None:
    norm = _strip_dot_slash(rel)
    for pat in patterns:
        if (
            fnmatch.fnmatch(norm, pat)
            or fnmatch.fnmatch(norm, pat.rstrip("/"))
            or (pat.endswith("/") and (norm.startswith(pat) or norm == pat.rstrip("/")))
        ):
            return pat
    return None


def _is_protected_for_unlocked(rel: str, protected_patterns: list[str]) -> bool:
    norm = _strip_dot_slash(rel)
    if _match_pattern(norm, protected_patterns) is not None:
        return True
    if (
        norm == "tests"
        or norm.startswith("tests/")
        or norm == "eval"
        or norm.startswith("eval/")
        or norm == "evals"
        or norm.startswith("evals/")
        or norm == "scripts/run_all_checks.sh"
    ):
        return True
    return False


def _git(workspace: Path, *args: str, text: bool = True) -> subprocess.CompletedProcess[Any]:
    cmd = ["git", *HARDENED_GIT_FLAGS, "-C", str(workspace), *args]
    if text:
        return subprocess.run(
            cmd,
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
    return subprocess.run(cmd, shell=False, capture_output=True)


def _snapshot_git_meta(workspace: Path) -> dict[str, dict[str, Any]]:
    meta: dict[str, dict[str, Any]] = {}
    git_dir = workspace / ".git"
    if not git_dir.is_dir():
        return meta

    candidates: list[Path] = []
    for rel in ("config", "info/exclude"):
        p = git_dir / rel
        if p.is_file() and not p.is_symlink():
            candidates.append(p)
    hooks_dir = git_dir / "hooks"
    if hooks_dir.is_dir():
        for root, _, files in os.walk(hooks_dir, followlinks=False):
            for fname in sorted(files):
                p = Path(root) / fname
                if p.is_file() and not p.is_symlink():
                    candidates.append(p)

    for p in sorted(candidates):
        rel = p.relative_to(workspace).as_posix()
        raw = p.read_bytes()
        mode = p.stat().st_mode & 0o777
        meta[rel] = {
            "sha256": _sha256_bytes(raw),
            "mode": mode,
            "content_b64": base64.b64encode(raw).decode("ascii"),
        }
    return meta


def _snapshot_host_dirs(workspace: Path) -> dict[str, str]:
    hashes: dict[str, str] = {}
    for base_rel in (".muse-cipher", ".tmp/run_logs"):
        base_dir = workspace / base_rel
        if not base_dir.is_dir():
            continue
        for root, dirs, files in os.walk(base_dir, followlinks=False):
            dirs.sort()
            for fname in sorted(files):
                p = Path(root) / fname
                if p.is_file() and not p.is_symlink():
                    rel = p.relative_to(workspace).as_posix()
                    hashes[rel] = _sha256_file(p)
    return hashes


def _scan_shadow_entries(directory: Path) -> dict[str, str]:
    """Return mapping of `{module_name: kind}` ('file' or 'pkg') for entries in `directory`."""
    found: dict[str, str] = {}
    if not directory.is_dir():
        return found
    for entry in sorted(directory.iterdir()):
        if entry.name.startswith("."):
            continue
        if entry.is_file() and entry.suffix == ".py":
            mod = entry.stem
            if mod in _SHADOW_NAMES:
                found[entry.name] = "file"
        elif entry.is_dir() and (entry / "__init__.py").is_file():
            mod = entry.name
            if mod in _SHADOW_NAMES:
                found[entry.name] = "pkg"
    return found


def _scan_runner_traps(workspace: Path) -> dict[str, str]:
    traps: dict[str, str] = {}
    for root, dirs, files in os.walk(workspace, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in _WALK_SKIP_DIRS)
        for fname in sorted(files):
            if fname in _RUNNER_TRAP_FILENAMES or fname.endswith(".pth"):
                p = Path(root) / fname
                if p.is_file() and not p.is_symlink():
                    rel = p.relative_to(workspace).as_posix()
                    traps[rel] = _sha256_file(p)
    return traps


def _parse_porcelain_z(raw: str) -> list[tuple[str, str, str | None]]:
    """Parse `git status --porcelain=v1 -z -uall` output into `(xy, path, orig_path)`."""
    if not raw:
        return []
    tokens = raw.split("\0")
    entries: list[tuple[str, str, str | None]] = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if not tok:
            i += 1
            continue
        if len(tok) < 4:
            i += 1
            continue
        xy = tok[:2]
        path = tok[3:]
        orig_path: str | None = None
        if xy[0] in {"R", "C"} and i + 1 < len(tokens):
            orig_path = tokens[i + 1]
            i += 2
        else:
            i += 1
        entries.append((xy, path, orig_path))
    return entries


def _list_untracked(workspace: Path) -> list[str]:
    proc = _git(workspace, "status", "--porcelain=v1", "-z", "-uall")
    if proc.returncode != 0:
        raise RuntimeError(f"git status failed: {(proc.stderr or proc.stdout).strip()}")
    untracked: list[str] = []
    for xy, path, _ in _parse_porcelain_z(proc.stdout):
        if xy == "??":
            untracked.append(path)
    return sorted(untracked)


def _baseline_path(state_home: Path, run_id: str) -> Path:
    safe_run_id = validate_run_id(run_id)
    return state_home / "runs" / safe_run_id / "diff_baseline.json"


def capture_diff_baseline(workspace: Path, state_home: Path, run_id: str) -> dict[str, Any]:
    """Capture and store cross-hook diff baseline at `$STATE_HOME/runs/<run_id>/diff_baseline.json`."""
    ws = Path(workspace)
    home = Path(state_home)
    safe_run_id = validate_run_id(run_id)
    with run_state_lock(home, safe_run_id) as lock_path:
        baseline = {
            "run_id": safe_run_id,
            "workspace": str(ws),
            "captured_at": _utc_now_iso(),
            "updated_at": _utc_now_iso(),
            "git_meta": _snapshot_git_meta(ws),
            "host_dirs": _snapshot_host_dirs(ws),
            "untracked_allowlist": _list_untracked(ws),
            "baseline_shadow_root": _scan_shadow_entries(ws),
            "baseline_shadow_scripts": _scan_shadow_entries(ws / "scripts"),
            "baseline_runner_traps": _scan_runner_traps(ws),
        }
        atomic_write_json(_baseline_path(home, safe_run_id), baseline, mode=0o600, lock_path=lock_path)
    return baseline


def refresh_diff_baseline(
    workspace: Path,
    state_home: Path,
    run_id: str,
    *,
    hold_lock: bool = True,
) -> dict[str, Any]:
    """Atomically refresh `.muse-cipher/**` & `.tmp/run_logs/**` hashes in `diff_baseline.json`."""
    ws = Path(workspace)
    home = Path(state_home)
    safe_run_id = validate_run_id(run_id)
    bpath = _baseline_path(home, safe_run_id)

    def _do_refresh(lock_path: Path) -> dict[str, Any]:
        if not bpath.is_file():
            baseline = {
                "run_id": safe_run_id,
                "workspace": str(ws),
                "captured_at": _utc_now_iso(),
                "updated_at": _utc_now_iso(),
                "git_meta": _snapshot_git_meta(ws),
                "host_dirs": _snapshot_host_dirs(ws),
                "untracked_allowlist": _list_untracked(ws),
                "baseline_shadow_root": _scan_shadow_entries(ws),
                "baseline_shadow_scripts": _scan_shadow_entries(ws / "scripts"),
                "baseline_runner_traps": _scan_runner_traps(ws),
            }
        else:
            baseline = json.loads(bpath.read_text(encoding="utf-8"))
            baseline["host_dirs"] = _snapshot_host_dirs(ws)
            baseline["updated_at"] = _utc_now_iso()
        atomic_write_json(bpath, baseline, mode=0o600, lock_path=lock_path)
        return baseline

    if hold_lock:
        with run_state_lock(home, safe_run_id) as lock_path:
            return _do_refresh(lock_path)

    lock_path = home / "runs" / safe_run_id / "run_state.lock"
    return _do_refresh(lock_path)


def _restore_git_meta(workspace: Path, expected_meta: dict[str, dict[str, Any]]) -> tuple[list[dict[str, str]], list[str]]:
    violations: list[dict[str, str]] = []
    reverted: list[str] = []

    for rel, info in expected_meta.items():
        target = workspace / rel
        expected_sha = info["sha256"]
        raw_bytes = base64.b64decode(info["content_b64"])
        mode = int(info.get("mode", 0o644))

        tampered = False
        if target.is_symlink():
            target.unlink()
            tampered = True
        elif not target.is_file():
            tampered = True
        else:
            if _sha256_file(target) != expected_sha:
                tampered = True

        if tampered:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw_bytes)
            os.chmod(target, mode)
            violations.append({"type": "git_meta_tampered", "path": rel})
            reverted.append(rel)

    # Detect any newly planted files in .git/hooks or unexpected .git/{config,info/exclude}
    git_dir = workspace / ".git"
    hooks_dir = git_dir / "hooks"
    if hooks_dir.is_dir():
        for root, _, files in os.walk(hooks_dir, followlinks=False):
            for fname in sorted(files):
                p = Path(root) / fname
                rel = p.relative_to(workspace).as_posix()
                if rel not in expected_meta:
                    if p.is_symlink() or p.is_file():
                        p.unlink()
                        violations.append({"type": "git_hook_planted", "path": rel})
                        reverted.append(rel)

    return violations, reverted


def _verify_host_dirs(workspace: Path, expected_hashes: dict[str, str]) -> tuple[list[dict[str, str]], list[str]]:
    violations: list[dict[str, str]] = []
    reverted: list[str] = []
    current_hashes = _snapshot_host_dirs(workspace)

    for rel, exp_sha in sorted(expected_hashes.items()):
        cur_sha = current_hashes.get(rel)
        if cur_sha is None:
            violations.append({"type": "host_dir_missing", "path": rel})
        elif cur_sha != exp_sha:
            violations.append({"type": "host_dir_tampered", "path": rel})

    for rel in sorted(current_hashes):
        if rel not in expected_hashes:
            p = workspace / rel
            try:
                p.unlink()
            except OSError:
                pass
            violations.append({"type": "host_dir_untracked", "path": rel})
            reverted.append(rel)

    return violations, reverted


def _verify_fs_walk_and_shadowing(
    workspace: Path,
    baseline: dict[str, Any],
) -> tuple[list[dict[str, str]], list[str]]:
    violations: list[dict[str, str]] = []
    reverted: list[str] = []

    baseline_traps: dict[str, str] = baseline.get("baseline_runner_traps", {})
    current_traps = _scan_runner_traps(workspace)
    for rel, cur_sha in sorted(current_traps.items()):
        exp_sha = baseline_traps.get(rel)
        if exp_sha is None or cur_sha != exp_sha:
            p = workspace / rel
            if exp_sha is None and p.exists():
                p.unlink()
                reverted.append(rel)
            violations.append({"type": "runner_trap", "path": rel})

    for base_dir, base_key, prefix in (
        (workspace, "baseline_shadow_root", ""),
        (workspace / "scripts", "baseline_shadow_scripts", "scripts/"),
    ):
        baseline_entries: dict[str, str] = baseline.get(base_key, {})
        current_entries = _scan_shadow_entries(base_dir)
        for name, kind in sorted(current_entries.items()):
            if name not in baseline_entries:
                target = base_dir / name
                rel = f"{prefix}{name}"
                if kind == "file" and target.is_file():
                    target.unlink()
                    reverted.append(rel)
                elif kind == "pkg" and target.is_dir():
                    shutil.rmtree(target)
                    reverted.append(rel)
                violations.append({"type": "anti_shadowing", "path": rel})

    return violations, reverted


def _revert_git_entry(workspace: Path, xy: str, path: str, orig_path: str | None) -> None:
    target = workspace / path
    if xy == "??":
        if target.is_symlink() or target.is_file():
            target.unlink()
        elif target.is_dir():
            shutil.rmtree(target)
        return

    x_status = xy[0]
    if x_status == "A":
        _git(workspace, "reset", "-q", "HEAD", "--", path)
        if target.is_symlink() or target.is_file():
            target.unlink()
        elif target.is_dir():
            shutil.rmtree(target)
        return

    if x_status == "R" and orig_path:
        _git(workspace, "reset", "-q", "HEAD", "--", path, orig_path)
        if target.is_symlink() or target.is_file():
            target.unlink()
        elif target.is_dir():
            shutil.rmtree(target)
        _git(workspace, "checkout", "HEAD", "--", orig_path)
        return

    if x_status not in (" ", "?"):
        _git(workspace, "reset", "-q", "HEAD", "--", path)
    _git(workspace, "checkout", "HEAD", "--", path)


def verify_and_enforce_diff(
    workspace: Path,
    state_home: Path,
    run_id: str,
    *,
    unlocked: bool,
    protected_paths_file: Path | None = None,
) -> dict[str, Any]:
    """Verify workspace integrity and enforce diff/protection rules against `diff_baseline.json`."""
    ws = Path(workspace)
    home = Path(state_home)
    safe_run_id = validate_run_id(run_id)
    bpath = _baseline_path(home, safe_run_id)

    with run_state_lock(home, safe_run_id):
        if not bpath.is_file():
            raise FileNotFoundError(f"diff_baseline.json not found for run_id={safe_run_id}: {bpath}")
        baseline = json.loads(bpath.read_text(encoding="utf-8"))

        violations: list[dict[str, str]] = []
        reverted: list[str] = []

        # Step 1 (FIRST, BEFORE any git invocation): verify & restore .git/{config,hooks/**,info/exclude}
        v_git, r_git = _restore_git_meta(ws, baseline.get("git_meta", {}))
        violations.extend(v_git)
        reverted.extend(r_git)

        # Step 2: verify .muse-cipher/** and .tmp/run_logs/** hashes
        v_host, r_host = _verify_host_dirs(ws, baseline.get("host_dirs", {}))
        violations.extend(v_host)
        reverted.extend(r_host)

        # Step 3: direct filesystem walk independent of .gitignore/.git/info/exclude + anti-shadowing
        v_walk, r_walk = _verify_fs_walk_and_shadowing(ws, baseline)
        violations.extend(v_walk)
        reverted.extend(r_walk)

        # Step 4: hardened git status --porcelain
        proc = _git(ws, "status", "--porcelain=v1", "-z", "-uall")
        if proc.returncode != 0:
            raise RuntimeError(f"git status failed: {(proc.stderr or proc.stdout).strip()}")

        allowlist = set(baseline.get("untracked_allowlist", []))
        if protected_paths_file is None:
            protected_paths_file = ws / "config" / "protected_paths.txt"
        protected_patterns = load_protected_patterns(protected_paths_file)

        for xy, path, orig_path in _parse_porcelain_z(proc.stdout):
            if xy == "??":
                if path in allowlist:
                    continue
                if (
                    path == ".muse-cipher"
                    or path.startswith(".muse-cipher/")
                    or path == ".tmp/run_logs"
                    or path.startswith(".tmp/run_logs/")
                ):
                    continue
                if not unlocked:
                    _revert_git_entry(ws, xy, path, orig_path)
                    violations.append({"type": "locked_diff_untracked", "path": path})
                    reverted.append(path)
                elif _is_protected_for_unlocked(path, protected_patterns):
                    _revert_git_entry(ws, xy, path, orig_path)
                    violations.append({"type": "protected_path_diff", "path": path})
                    reverted.append(path)
            else:
                if not unlocked:
                    _revert_git_entry(ws, xy, path, orig_path)
                    violations.append({"type": "locked_diff_tracked", "path": path})
                    reverted.append(path)
                else:
                    hit = _is_protected_for_unlocked(path, protected_patterns) or (
                        orig_path is not None and _is_protected_for_unlocked(orig_path, protected_patterns)
                    )
                    if hit:
                        _revert_git_entry(ws, xy, path, orig_path)
                        violations.append({"type": "protected_path_diff", "path": path})
                        reverted.append(path)

    return {
        "ok": len(violations) == 0,
        "unlocked": unlocked,
        "violations": violations,
        "reverted": sorted(set(reverted)),
    }


def _select_snapshot_paths(tree_paths: list[str], *, require_policy_rules: bool) -> list[str]:
    selected: list[str] = []
    tree_set = set(tree_paths)

    if require_policy_rules and "config/policy_rules.yaml" not in tree_set:
        raise RuntimeError("config/policy_rules.yaml required in HEAD commit but not found")

    for rel in sorted(tree_paths):
        if rel.startswith("cipher/"):
            selected.append(rel)
        elif rel in _HOST_CALLED_SCRIPTS:
            selected.append(rel)
        elif rel.startswith("config/") and rel.count("/") == 1 and (rel.endswith(".txt") or rel.endswith(".yaml")):
            selected.append(rel)
        elif rel == "skills/router/registry.json":
            selected.append(rel)
        elif rel.startswith("tests/bad/") or rel.startswith("tests/good/"):
            selected.append(rel)
        elif rel == "state/facts.json":
            selected.append(rel)
    return selected


def build_or_verify_snapshot(
    repo: Path,
    state_home: Path,
    *,
    commit_sha: str | None = None,
    require_policy_rules: bool = False,
) -> Path:
    """Build immutable runtime snapshot from `commit_sha` via `git show` or verify existing manifest."""
    repo_path = Path(repo)
    home_path = Path(state_home)

    if commit_sha is None:
        proc = _git(repo_path, "rev-parse", "HEAD")
        if proc.returncode != 0:
            raise RuntimeError(f"git rev-parse HEAD failed: {(proc.stderr or proc.stdout).strip()}")
        commit_sha = proc.stdout.strip()

    if not _SHA_HEX_RE.match(commit_sha):
        raise ValueError(f"Invalid commit SHA: {commit_sha!r}")

    snap_root = home_path / "runtime_snapshot"
    snap_dir = snap_root / commit_sha
    manifest_path = snap_dir / "manifest.sha256.json"
    snap_lock = snap_root / f"{commit_sha}.lock"

    with sidecar_lock(snap_lock):
        if manifest_path.is_file():
            try:
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            except (OSError, ValueError, json.JSONDecodeError) as exc:
                raise RuntimeError(f"Corrupt snapshot manifest: {manifest_path}") from exc

            if not isinstance(manifest, dict) or manifest.get("commit_sha") != commit_sha:
                raise RuntimeError("Snapshot manifest commit_sha mismatch")

            files_map = manifest.get("files")
            if not isinstance(files_map, dict) or not files_map:
                raise RuntimeError("Snapshot manifest files map invalid or empty")

            if require_policy_rules and "config/policy_rules.yaml" not in files_map:
                raise RuntimeError("Snapshot missing required config/policy_rules.yaml")

            for rel, expected_sha in files_map.items():
                fpath = snap_dir / rel
                if not fpath.is_file() or fpath.is_symlink():
                    raise RuntimeError(f"Snapshot missing file: {rel}")
                actual_sha = _sha256_file(fpath)
                if actual_sha != expected_sha:
                    raise RuntimeError(
                        f"Snapshot SHA-256 mismatch for {rel}: expected {expected_sha}, got {actual_sha}"
                    )

            # Fail-closed if unexpected files were planted inside snapshot dir
            expected_set = set(files_map.keys()) | {"manifest.sha256.json", "manifest.sha256.json.lock"}
            for root, _, files in os.walk(snap_dir, followlinks=False):
                for fname in files:
                    p = Path(root) / fname
                    rel = p.relative_to(snap_dir).as_posix()
                    if rel not in expected_set:
                        raise RuntimeError(f"Unexpected file in runtime snapshot: {rel}")

            return snap_dir

        ls_proc = _git(repo_path, "ls-tree", "-r", "--name-only", commit_sha)
        if ls_proc.returncode != 0:
            raise RuntimeError(f"git ls-tree failed for {commit_sha}: {(ls_proc.stderr or ls_proc.stdout).strip()}")

        tree_paths = [line.strip() for line in ls_proc.stdout.splitlines() if line.strip()]
        selected_paths = _select_snapshot_paths(tree_paths, require_policy_rules=require_policy_rules)

        snap_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(snap_root, 0o700)
            os.chmod(snap_dir, 0o700)
        except OSError:
            pass

        files_sha: dict[str, str] = {}
        for rel in selected_paths:
            show_proc = _git(repo_path, "show", f"{commit_sha}:{rel}", text=False)
            if show_proc.returncode != 0:
                raise RuntimeError(f"git show {commit_sha}:{rel} failed")
            raw = show_proc.stdout
            dest = snap_dir / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(raw)
            os.chmod(dest, 0o444)
            files_sha[rel] = _sha256_bytes(raw)

        manifest_obj = {
            "commit_sha": commit_sha,
            "generated_at": _utc_now_iso(),
            "files": files_sha,
        }
        atomic_write_json(manifest_path, manifest_obj, mode=0o600, lock_path=snap_lock)
        return snap_dir
