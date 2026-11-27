"""Host-enforced reproduction gate, bwrap sandbox argv builder, and clean-copy fallback."""

from __future__ import annotations

import argparse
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
import tempfile
from typing import Any, Literal

from cipher.action_interface import scrubber
from cipher.context_state.home_resolver import TAINT_CLEAN, read_taint, resolve_state_home
from cipher.context_state.io_safe import (
    atomic_write_json,
    run_state_lock,
    validate_run_id,
)
from cipher.verification import diff_guard

TASK_TYPES: tuple[str, ...] = ("bugfix", "feature", "refactor", "docs_config")

_SYSTEM_MOUNTS: tuple[str, ...] = (
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/etc/alternatives",
    "/etc/ld.so.cache",
    "/etc/ssl",
)

_TOP_RO_DIRS: tuple[str, ...] = (
    ".git",
    ".muse-cipher",
    ".tmp",
    "tests",
    "eval",
    "evals",
    "cipher",
    "config",
)

_WORKSPACE_MOUNT_SUBDIRS: tuple[str, ...] = (
    ".tmp/run_logs/clean",
    ".tmp/run_logs/tainted",
    ".muse-cipher/artifacts/clean",
    ".muse-cipher/artifacts/tainted",
    ".muse-cipher/state",
)

_SOUL_FIXTURE_CONTENT = (
    "<!-- muse-rsi:system:start -->\n"
    "## 1. Autonomy\n"
    "sandbox\n"
    "<!-- muse-rsi:system:end -->\n"
)

_INVALID_EXIT_CODES: frozenset[int] = frozenset({5, 126, 127})
_INVALID_STDERR_CASE_INSENSITIVE: tuple[str, ...] = (
    "can't open file",
    "unrecognized arguments",
    "bwrap:",
    "execvp",
    "no such file",
)
_INVALID_STDERR_EXCEPTIONS_RE = re.compile(
    r"\b(?:ImportError|ModuleNotFoundError|SyntaxError)\b",
    re.IGNORECASE,
)

_FALLBACK_TRAP_FILES: frozenset[str] = frozenset(
    {
        "conftest.py",
        "sitecustomize.py",
        "usercustomize.py",
        "pytest.ini",
        "pyproject.toml",
        "setup.cfg",
        "tox.ini",
    }
)
_FALLBACK_SHADOW_NAMES: frozenset[str] = frozenset(sys.stdlib_module_names) | {
    "yaml",
    "pytest",
    "pkg_resources",
    "setuptools",
}


def _utc_now_iso() -> str:
    return (
        datetime.datetime.now(datetime.timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


def canonical_cmd_sha256(argv: list[str]) -> str:
    """Compute canonical SHA-256 of an argv list using compact JSON serialization."""
    if not isinstance(argv, list) or not all(isinstance(x, str) for x in argv):
        raise ValueError("argv must be a list of strings")
    payload = json.dumps(argv, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def prepare_soul_fixture(tmp_dir: Path) -> Path:
    """Create minimal read-only SOUL.md fixture inside `tmp_dir`."""
    target_dir = Path(tmp_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    soul_path = target_dir / "SOUL.md"
    if soul_path.exists():
        try:
            os.chmod(soul_path, 0o600)
        except OSError:
            pass
    soul_path.write_text(_SOUL_FIXTURE_CONTENT, encoding="utf-8")
    os.chmod(soul_path, 0o444)
    return soul_path


def is_invalid_probe(returncode: int, stderr_text: str) -> tuple[bool, str]:
    """Classify malformed probes or sandbox launch failures as INVALID_PROBE."""
    if returncode in _INVALID_EXIT_CODES:
        return True, f"invalid_exit_code:{returncode}"

    err = stderr_text or ""
    err_low = err.lower()
    for pat in _INVALID_STDERR_CASE_INSENSITIVE:
        if pat in err_low:
            return True, f"stderr_pattern:{pat}"

    exc_match = _INVALID_STDERR_EXCEPTIONS_RE.search(err)
    if exc_match is not None:
        return True, f"stderr_exception:{exc_match.group(0)}"

    return False, ""


def _policy_path(state_home: Path, safe_run_id: str) -> Path:
    return state_home / "runs" / safe_run_id / "repro_policy.json"


def _evidence_path(state_home: Path, safe_run_id: str) -> Path:
    return state_home / "runs" / safe_run_id / "repro_evidence.json"


def write_repro_policy(
    state_home: str | Path,
    run_id: str,
    *,
    task_type: str,
    repro_cmd_allowlist: dict[str, list[str]],
    edge_probes: list[str] | None = None,
    repo: Path | None = None,
    task_id: str = "",
    allowed_binaries: list[str] | None = None,
) -> dict[str, Any]:
    """Write host-only `$STATE_HOME/runs/<run_id>/repro_policy.json` with locked SHA-256 hashes."""
    safe_run_id = validate_run_id(run_id)
    if task_type not in TASK_TYPES:
        raise ValueError(f"Unsupported task_type {task_type!r}; expected one of {TASK_TYPES}")
    if not isinstance(repro_cmd_allowlist, dict):
        raise ValueError("repro_cmd_allowlist must be a dict mapping key -> argv list")
    if task_type == "bugfix" and "primary" not in repro_cmd_allowlist:
        raise ValueError("bugfix repro policy requires 'primary' command in repro_cmd_allowlist")

    normalized_allowlist: dict[str, list[str]] = {}
    cmd_hashes: dict[str, str] = {}
    for key, argv in repro_cmd_allowlist.items():
        if not isinstance(key, str) or not key.strip():
            raise ValueError(f"Invalid allowlist key: {key!r}")
        if (
            not isinstance(argv, list)
            or not argv
            or not all(isinstance(tok, str) for tok in argv)
            or not argv[0]
        ):
            raise ValueError(f"Allowlist command for {key!r} must be a non-empty list[str]")
        cmd_copy = list(argv)
        normalized_allowlist[key] = cmd_copy
        cmd_hashes[key] = canonical_cmd_sha256(cmd_copy)

    if edge_probes is None:
        resolved_edges = [k for k in normalized_allowlist if k.startswith("edge_")]
    else:
        resolved_edges = []
        for ek in edge_probes:
            if ek not in normalized_allowlist:
                raise ValueError(f"Edge probe key {ek!r} missing from repro_cmd_allowlist")
            resolved_edges.append(ek)

    policy: dict[str, Any] = {
        "schema_version": 1,
        "run_id": safe_run_id,
        "task_id": task_id,
        "task_type": task_type,
        "shell": False,
        "allowed_binaries": (
            list(allowed_binaries) if allowed_binaries is not None else ["python3", "bash"]
        ),
        "repro_cmd_allowlist": normalized_allowlist,
        "repro_cmd_sha256": cmd_hashes,
        "edge_probes": resolved_edges,
    }
    if repo is not None:
        policy["repo"] = str(repo)

    home = Path(state_home)
    with run_state_lock(home, safe_run_id) as lock_path:
        atomic_write_json(
            _policy_path(home, safe_run_id),
            policy,
            mode=0o600,
            lock_path=lock_path,
        )
    return policy


def verify_policy_command(policy: dict[str, Any], key: str) -> list[str]:
    """Fail-closed verification of a keyed command in `repro_policy.json`."""
    if not isinstance(policy, dict):
        raise ValueError("Invalid repro_policy structure")
    if policy.get("shell") is True:
        raise ValueError("shell=True is forbidden in repro_policy")

    allowlist = policy.get("repro_cmd_allowlist")
    hashes = policy.get("repro_cmd_sha256")
    if not isinstance(allowlist, dict) or not isinstance(hashes, dict):
        raise ValueError("repro_policy missing repro_cmd_allowlist or repro_cmd_sha256")

    if key not in allowlist or key not in hashes:
        raise KeyError(f"Command key {key!r} missing from repro_policy")

    argv = allowlist[key]
    expected_sha = hashes[key]
    if (
        not isinstance(argv, list)
        or not argv
        or not all(isinstance(tok, str) for tok in argv)
        or not argv[0]
    ):
        raise ValueError(f"Invalid command argv for key {key!r}")
    if not isinstance(expected_sha, str) or canonical_cmd_sha256(argv) != expected_sha:
        raise ValueError(f"repro_cmd_sha256 mismatch for key {key!r}")

    return list(argv)


def _match_protected_pattern(rel: str, patterns: list[str]) -> bool:
    for pat in patterns:
        stripped = pat.rstrip("/")
        if (
            fnmatch.fnmatch(rel, pat)
            or fnmatch.fnmatch(rel, stripped)
            or (pat.endswith("/") and (rel == stripped or rel.startswith(pat)))
        ):
            return True
    return False


def _expand_protected_targets(
    workspace: Path,
    static_items: list[str],
    patterns: list[str],
) -> list[str]:
    seen: set[str] = set()
    targets: list[str] = []

    for rel in static_items:
        if rel not in seen and os.path.exists(workspace / rel):
            seen.add(rel)
            targets.append(rel)

    if not workspace.is_dir():
        return targets

    for root, dirs, files in os.walk(workspace, followlinks=False):
        rel_dir = Path(root).relative_to(workspace)
        if rel_dir.parts and rel_dir.parts[0] in {".git", ".tmp", ".muse-cipher"}:
            dirs[:] = []
            continue

        kept_dirs: list[str] = []
        for dname in sorted(dirs):
            rel = (rel_dir / dname).as_posix() if rel_dir.parts else dname
            if _match_protected_pattern(rel, patterns):
                if rel not in seen:
                    seen.add(rel)
                    targets.append(rel)
            else:
                kept_dirs.append(dname)
        dirs[:] = kept_dirs

        for fname in sorted(files):
            rel = (rel_dir / fname).as_posix() if rel_dir.parts else fname
            if rel in seen:
                continue
            if _match_protected_pattern(rel, patterns):
                seen.add(rel)
                targets.append(rel)

    return targets


def _ensure_workspace_mountpoints(workspace: Path) -> None:
    if not workspace.exists():
        return
    for sub in _WORKSPACE_MOUNT_SUBDIRS:
        try:
            (workspace / sub).mkdir(parents=True, exist_ok=True)
        except OSError:
            pass


def _append_system_mounts(argv: list[str]) -> None:
    for sys_path in _SYSTEM_MOUNTS:
        if os.path.islink(sys_path):
            argv.extend(["--symlink", os.readlink(sys_path), sys_path])
        elif os.path.exists(sys_path):
            argv.extend(["--ro-bind", sys_path, sys_path])


def build_bwrap_argv(
    *,
    mode: Literal["ro_verify", "rw_unlocked"],
    workspace: Path,
    cmd: list[str],
    taint_state: str = "clean",
    protected_paths_file: Path | None = None,
    repo: Path | None = None,
    soul_fixture: Path | None = None,
) -> list[str]:
    """Build full bubblewrap argv in Python (shell=False, usr-merge safe, zero subshell expansion)."""
    if mode not in ("ro_verify", "rw_unlocked"):
        raise ValueError(f"Unsupported bwrap mode: {mode!r}")
    if not isinstance(cmd, list) or not cmd or not all(isinstance(tok, str) for tok in cmd):
        raise ValueError("cmd must be a non-empty list[str]")

    ws = Path(workspace)
    _ensure_workspace_mountpoints(ws)

    argv: list[str] = ["bwrap", "--unshare-net", "--die-with-parent", "--new-session"]
    _append_system_mounts(argv)
    argv.extend(["--proc", "/proc", "--dev", "/dev"])

    if mode == "ro_verify":
        argv.extend(["--ro-bind", str(ws), "/work"])
    else:
        argv.extend(["--bind", str(ws), "/work"])
        top_ro_set = set(_TOP_RO_DIRS)
        for rel in _TOP_RO_DIRS:
            src = ws / rel
            if os.path.exists(src):
                argv.extend(["--ro-bind", str(src), f"/work/{rel}"])

        pat_file = (
            Path(protected_paths_file)
            if protected_paths_file is not None
            else (ws / "config" / "protected_paths.txt")
        )
        patterns = diff_guard.load_protected_patterns(pat_file)
        for rel in _expand_protected_targets(ws, ["scripts/run_all_checks.sh"], patterns):
            if rel.split("/", 1)[0] in top_ro_set:
                continue
            src = ws / rel
            if os.path.exists(src):
                argv.extend(["--ro-bind", str(src), f"/work/{rel}"])

    if repo is not None:
        repo_path = Path(repo)
        ws_resolved = Path(os.path.realpath(str(ws)))
        repo_resolved = Path(os.path.realpath(str(repo_path)))
        if repo_resolved != ws_resolved:
            argv.extend(["--ro-bind", str(repo_path), "/repo"])
            if repo_path.exists():
                for sub in (".tmp", ".muse-cipher"):
                    try:
                        (repo_path / sub).mkdir(parents=True, exist_ok=True)
                    except OSError:
                        pass
                if os.path.exists(repo_path / ".tmp"):
                    argv.extend(["--tmpfs", "/repo/.tmp"])
                if os.path.exists(repo_path / ".muse-cipher"):
                    argv.extend(["--tmpfs", "/repo/.muse-cipher"])
            else:
                argv.extend(["--tmpfs", "/repo/.tmp", "--tmpfs", "/repo/.muse-cipher"])

    if taint_state == TAINT_CLEAN:
        if not ws.exists() or os.path.exists(ws / ".tmp" / "run_logs" / "tainted"):
            argv.extend(["--tmpfs", "/work/.tmp/run_logs/tainted"])
        if not ws.exists() or os.path.exists(ws / ".muse-cipher" / "artifacts" / "tainted"):
            argv.extend(["--tmpfs", "/work/.muse-cipher/artifacts/tainted"])

    argv.extend(
        [
            "--tmpfs",
            "/tmp",
            "--dir",
            "/tmp/sandbox_home",
            "--setenv",
            "HOME",
            "/tmp/sandbox_home",
            "--unsetenv",
            "MUSE_CIPHER_HOME",
            "--unsetenv",
            "MUSE_RSI_HOME",
            "--setenv",
            "PYTHONNOUSERSITE",
            "1",
        ]
    )

    if soul_fixture is not None:
        argv.extend(
            [
                "--ro-bind",
                str(soul_fixture),
                "/tmp/sandbox_home/SOUL.md",
                "--setenv",
                "MUSE_RSI_SOUL",
                "/tmp/sandbox_home/SOUL.md",
            ]
        )

    argv.extend(["--chdir", "/work", "--", *cmd])
    return argv


def is_bwrap_usable() -> bool:
    """Return True if `bwrap` exists on PATH and a micro-sandbox probe succeeds."""
    if shutil.which("bwrap") is None:
        return False

    probe_argv: list[str] = ["bwrap", "--unshare-net", "--die-with-parent", "--new-session"]
    _append_system_mounts(probe_argv)
    probe_argv.extend(["--proc", "/proc", "--dev", "/dev", "--", "true"])
    try:
        proc = subprocess.run(
            probe_argv,
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
        )
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _sha256_file_bytes(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _collect_tree_hashes(
    root_dir: Path,
    prefix: str,
    out: dict[str, str],
    *,
    exclude_dir: Path | None = None,
) -> None:
    if not root_dir.exists():
        return
    exclude_real = os.path.realpath(str(exclude_dir)) if exclude_dir is not None else None
    for root, dirs, files in os.walk(root_dir, followlinks=False):
        if exclude_real is not None:
            kept: list[str] = []
            for d in sorted(dirs):
                full_d = os.path.realpath(os.path.join(root, d))
                if full_d == exclude_real or full_d.startswith(exclude_real + os.sep):
                    continue
                kept.append(d)
            dirs[:] = kept
        else:
            dirs.sort()

        for fname in sorted(files):
            fpath = Path(root) / fname
            if fpath.is_symlink():
                rel = f"{prefix}/{fpath.relative_to(root_dir).as_posix()}"
                out[rel] = f"symlink:{os.readlink(fpath)}"
            elif fpath.is_file():
                rel = f"{prefix}/{fpath.relative_to(root_dir).as_posix()}"
                out[rel] = _sha256_file_bytes(fpath)


def _capture_host_integrity_hashes(
    *,
    workspace: Path,
    state_home: Path | None,
    exclude_sandbox_dir: Path,
) -> dict[str, str]:
    hashes: dict[str, str] = {}
    if state_home is not None:
        _collect_tree_hashes(
            state_home,
            "state_home",
            hashes,
            exclude_dir=exclude_sandbox_dir,
        )

    default_muse_rsi = Path.home() / ".muse-rsi"
    if state_home is None or os.path.realpath(str(default_muse_rsi)) != os.path.realpath(str(state_home)):
        _collect_tree_hashes(
            default_muse_rsi,
            "default_muse_rsi",
            hashes,
            exclude_dir=exclude_sandbox_dir,
        )

    git_dir = workspace / ".git"
    if git_dir.is_dir():
        for rel in ("config", "info/exclude"):
            p = git_dir / rel
            if p.is_file() and not p.is_symlink():
                hashes[f"ws_git/{rel}"] = _sha256_file_bytes(p)
        _collect_tree_hashes(git_dir / "hooks", "ws_git/hooks", hashes)

    _collect_tree_hashes(workspace / ".muse-cipher", "ws_muse_cipher", hashes)
    _collect_tree_hashes(workspace / ".tmp" / "run_logs", "ws_run_logs", hashes)
    return hashes


def _is_shadow_entry(rel_path: str) -> bool:
    parts = Path(rel_path).parts
    if len(parts) == 1:
        name = parts[0]
        stem = name[:-3] if name.endswith(".py") else name
        return stem in _FALLBACK_SHADOW_NAMES and (name.endswith(".py") or "." not in name)
    if len(parts) == 2 and parts[0] == "scripts":
        name = parts[1]
        stem = name[:-3] if name.endswith(".py") else name
        return stem in _FALLBACK_SHADOW_NAMES and (name.endswith(".py") or "." not in name)
    return False


def _is_filtered_in_clean_copy(rel_path: str, taint_state: str) -> bool:
    norm = rel_path.lstrip("./")
    if norm == ".git" or norm.startswith(".git/"):
        return True
    base = Path(norm).name
    if base in _FALLBACK_TRAP_FILES or base.endswith(".pth"):
        return True
    if _is_shadow_entry(norm):
        return True
    if taint_state == TAINT_CLEAN:
        if (
            norm == ".tmp/run_logs/tainted"
            or norm.startswith(".tmp/run_logs/tainted/")
            or norm == ".muse-cipher/artifacts/tainted"
            or norm.startswith(".muse-cipher/artifacts/tainted/")
        ):
            return True
    return False


def _is_clean_head_protected_rel(rel: str) -> bool:
    return (
        rel == "tests"
        or rel.startswith("tests/")
        or rel == "eval"
        or rel.startswith("eval/")
        or rel == "evals"
        or rel.startswith("evals/")
        or rel == "scripts/run_all_checks.sh"
        or rel == "config"
        or rel.startswith("config/")
    )


def _populate_clean_copy_workspace(
    workspace: Path,
    sandbox_work: Path,
    *,
    taint_state: str,
) -> None:
    sandbox_work.mkdir(parents=True, exist_ok=True)
    has_head = False
    if (workspace / ".git").is_dir():
        head_proc = diff_guard._git(workspace, "rev-parse", "--verify", "HEAD")
        has_head = head_proc.returncode == 0

    # Copy working tree files excluding .git, traps, shadowing, and tainted (if clean)
    if workspace.is_dir():
        for root, dirs, files in os.walk(workspace, followlinks=False):
            rel_dir = Path(root).relative_to(workspace)
            kept_dirs: list[str] = []
            for dname in sorted(dirs):
                rel = (rel_dir / dname).as_posix() if rel_dir.parts else dname
                if _is_filtered_in_clean_copy(rel, taint_state):
                    continue
                if has_head and _is_clean_head_protected_rel(rel):
                    continue
                kept_dirs.append(dname)
            dirs[:] = kept_dirs

            for fname in sorted(files):
                rel = (rel_dir / fname).as_posix() if rel_dir.parts else fname
                if _is_filtered_in_clean_copy(rel, taint_state):
                    continue
                if has_head and _is_clean_head_protected_rel(rel):
                    continue
                src = Path(root) / fname
                if src.is_symlink() or not src.is_file():
                    continue
                dst = sandbox_work / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)

    # Extract protected paths cleanly from HEAD when git HEAD is available
    if has_head:
        ls_proc = diff_guard._git(workspace, "ls-tree", "-r", "--name-only", "HEAD")
        if ls_proc.returncode == 0:
            for raw_rel in ls_proc.stdout.splitlines():
                rel = raw_rel.strip()
                if not rel or not _is_clean_head_protected_rel(rel):
                    continue
                if _is_filtered_in_clean_copy(rel, taint_state):
                    continue
                show_proc = diff_guard._git(workspace, "show", f"HEAD:{rel}", text=False)
                if show_proc.returncode != 0:
                    continue
                dst = sandbox_work / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes(show_proc.stdout)

    _ensure_workspace_mountpoints(sandbox_work)


def run_in_sandbox(
    cmd: list[str],
    *,
    workspace: Path,
    state_home: Path | None = None,
    run_id: str = "default",
    mode: Literal["ro_verify", "rw_unlocked"] = "ro_verify",
    taint_state: str = "clean",
    protected_paths_file: Path | None = None,
    repo: Path | None = None,
    timeout_sec: int = 300,
    allow_sandbox_fallback: bool = True,
    force_fallback: bool = False,
) -> dict[str, Any]:
    """Execute `cmd` inside bwrap (--unshare-net) or clean-copy fallback with host integrity checks."""
    if not isinstance(cmd, list) or not cmd or not all(isinstance(tok, str) for tok in cmd):
        raise ValueError("cmd must be a non-empty list[str]")

    safe_run_id = validate_run_id(run_id)
    ws = Path(workspace)
    home = Path(state_home) if state_home is not None else None
    _ensure_workspace_mountpoints(ws)

    with tempfile.TemporaryDirectory(prefix="cipher-soul-") as soul_tmp:
        soul_fixture = prepare_soul_fixture(Path(soul_tmp))

        if not force_fallback and is_bwrap_usable():
            bwrap_argv = build_bwrap_argv(
                mode=mode,
                workspace=ws,
                cmd=cmd,
                taint_state=taint_state,
                protected_paths_file=protected_paths_file,
                repo=repo,
                soul_fixture=soul_fixture,
            )
            try:
                proc = subprocess.run(
                    bwrap_argv,
                    shell=False,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=timeout_sec,
                )
                rc = proc.returncode
                stdout = proc.stdout or ""
                stderr = proc.stderr or ""
            except subprocess.TimeoutExpired as exc:
                rc = 124
                stdout = exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
                stderr = f"timeout after {timeout_sec}s"
            except OSError as exc:
                rc = 127
                stdout = ""
                stderr = f"bwrap: {exc}"

            invalid, reason = is_invalid_probe(rc, stderr)
            return {
                "returncode": rc,
                "stdout": stdout,
                "stderr": stderr,
                "backend": "bwrap",
                "argv": bwrap_argv,
                "cmd": list(cmd),
                "invalid_probe": invalid,
                "invalid_reason": reason,
            }

        if not allow_sandbox_fallback:
            raise RuntimeError("bwrap unavailable or blocked and allow_sandbox_fallback=False")

        sandbox_root = (home / "sandboxes") if home is not None else Path(tempfile.gettempdir())
        sandbox_dir = sandbox_root / f"sandbox_{safe_run_id}"
        shutil.rmtree(sandbox_dir, ignore_errors=True)

        before_hashes = _capture_host_integrity_hashes(
            workspace=ws,
            state_home=home,
            exclude_sandbox_dir=sandbox_dir,
        )

        try:
            sandbox_work = sandbox_dir / "work"
            sandbox_home = sandbox_dir / "home"
            _populate_clean_copy_workspace(ws, sandbox_work, taint_state=taint_state)
            fallback_soul = prepare_soul_fixture(sandbox_home)

            sanitized_env = os.environ.copy()
            sanitized_env.pop("MUSE_CIPHER_HOME", None)
            sanitized_env.pop("MUSE_RSI_HOME", None)
            sanitized_env["HOME"] = str(sandbox_home)
            sanitized_env["MUSE_RSI_SOUL"] = str(fallback_soul)
            sanitized_env["PYTHONNOUSERSITE"] = "1"

            try:
                proc = subprocess.run(
                    cmd,
                    cwd=str(sandbox_work),
                    shell=False,
                    env=sanitized_env,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=timeout_sec,
                )
                rc = proc.returncode
                stdout = proc.stdout or ""
                stderr = proc.stderr or ""
            except subprocess.TimeoutExpired as exc:
                rc = 124
                stdout = exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
                stderr = f"timeout after {timeout_sec}s"
            except OSError as exc:
                rc = 127
                stdout = ""
                stderr = f"execvp: {exc}"

            after_hashes = _capture_host_integrity_hashes(
                workspace=ws,
                state_home=home,
                exclude_sandbox_dir=sandbox_dir,
            )
            if after_hashes != before_hashes:
                raise RuntimeError("Fallback sandbox integrity violation: protected host/workspace hashes changed")

            invalid, reason = is_invalid_probe(rc, stderr)
            return {
                "returncode": rc,
                "stdout": stdout,
                "stderr": stderr,
                "backend": "clean_copy_fallback",
                "argv": list(cmd),
                "cmd": list(cmd),
                "invalid_probe": invalid,
                "invalid_reason": reason,
            }
        finally:
            shutil.rmtree(sandbox_dir, ignore_errors=True)


def run_repro_gate(
    state_home: str | Path,
    run_id: str,
    workspace: str | Path,
    *,
    repo: str | Path | None = None,
    taint_state: str | None = None,
    protected_paths_file: Path | None = None,
    allow_sandbox_fallback: bool = True,
    force_fallback: bool = False,
) -> dict[str, Any]:
    """Evaluate `repro_policy.json` in ro_verify sandbox and write `$STATE_HOME/runs/<run_id>/repro_evidence.json`."""
    safe_run_id = validate_run_id(run_id)
    home = Path(state_home)
    ws = Path(workspace)
    pol_path = _policy_path(home, safe_run_id)
    if not pol_path.is_file():
        raise FileNotFoundError(f"repro_policy.json not found for run_id={safe_run_id}: {pol_path}")

    policy = json.loads(pol_path.read_text(encoding="utf-8"))
    if not isinstance(policy, dict):
        raise ValueError("repro_policy.json must contain a JSON object")

    task_type = policy.get("task_type")
    if task_type not in TASK_TYPES:
        raise ValueError(f"Invalid task_type in repro_policy.json: {task_type!r}")

    effective_taint = taint_state if taint_state is not None else read_taint(home, safe_run_id)
    effective_repo: Path | None
    if repo is not None:
        effective_repo = Path(repo)
    elif isinstance(policy.get("repo"), str) and policy["repo"]:
        effective_repo = Path(policy["repo"])
    else:
        effective_repo = None

    probe_results: list[dict[str, Any]] = []
    edge_probes_run = 0
    cmd_argv: list[str] = []
    exit_code: int = 0
    unlocked = False
    status = ""
    reason = ""

    if task_type != "bugfix":
        unlocked = True
        status = "NON_BUGFIX_UNLOCKED"
        reason = "non_bugfix_task"
    else:
        primary_argv = verify_policy_command(policy, "primary")
        cmd_argv = primary_argv
        primary_res = run_in_sandbox(
            primary_argv,
            workspace=ws,
            state_home=home,
            run_id=safe_run_id,
            mode="ro_verify",
            taint_state=effective_taint,
            protected_paths_file=protected_paths_file,
            repo=effective_repo,
            allow_sandbox_fallback=allow_sandbox_fallback,
            force_fallback=force_fallback,
        )
        probe_results.append(
            {
                "key": "primary",
                "cmd_argv": primary_argv,
                "returncode": primary_res["returncode"],
                "backend": primary_res["backend"],
                "invalid_probe": primary_res["invalid_probe"],
                "invalid_reason": primary_res["invalid_reason"],
                "stderr": primary_res["stderr"],
            }
        )
        exit_code = int(primary_res["returncode"])

        if primary_res["invalid_probe"]:
            unlocked = False
            status = "INVALID_PROBE"
            reason = primary_res["invalid_reason"] or "primary_invalid_probe"
        elif exit_code != 0:
            unlocked = True
            status = "REPRO_CONFIRMED"
            reason = "primary_repro_failed_validly"
        else:
            edge_keys = policy.get("edge_probes", [])
            if not isinstance(edge_keys, list):
                raise ValueError("repro_policy.json edge_probes must be a list")

            confirmed_edge = False
            invalid_edge = False
            for edge_key in edge_keys:
                edge_argv = verify_policy_command(policy, str(edge_key))
                edge_probes_run += 1
                edge_res = run_in_sandbox(
                    edge_argv,
                    workspace=ws,
                    state_home=home,
                    run_id=safe_run_id,
                    mode="ro_verify",
                    taint_state=effective_taint,
                    protected_paths_file=protected_paths_file,
                    repo=effective_repo,
                    allow_sandbox_fallback=allow_sandbox_fallback,
                    force_fallback=force_fallback,
                )
                probe_results.append(
                    {
                        "key": str(edge_key),
                        "cmd_argv": edge_argv,
                        "returncode": edge_res["returncode"],
                        "backend": edge_res["backend"],
                        "invalid_probe": edge_res["invalid_probe"],
                        "invalid_reason": edge_res["invalid_reason"],
                        "stderr": edge_res["stderr"],
                    }
                )
                cmd_argv = edge_argv
                exit_code = int(edge_res["returncode"])

                if edge_res["invalid_probe"]:
                    unlocked = False
                    status = "INVALID_PROBE"
                    reason = edge_res["invalid_reason"] or f"{edge_key}_invalid_probe"
                    invalid_edge = True
                    break
                if exit_code != 0:
                    unlocked = True
                    status = "EDGE_REPRO_CONFIRMED"
                    reason = f"edge_probe_failed_validly:{edge_key}"
                    confirmed_edge = True
                    break

            if not invalid_edge and not confirmed_edge:
                unlocked = False
                status = "ABSTAIN_ALREADY_PASSING"
                reason = "primary_and_edge_probes_passed"

    evidence = {
        "schema_version": 1,
        "run_id": safe_run_id,
        "task_id": policy.get("task_id", ""),
        "task_type": task_type,
        "status": status,
        "reason": reason,
        "cmd_argv": cmd_argv,
        "exit_code": exit_code,
        "edge_probes_run": edge_probes_run,
        "probes": probe_results,
        "unlocked": unlocked,
        "recorded_at": _utc_now_iso(),
    }
    scrubbed_evidence = scrubber.scrub_obj(evidence)
    with run_state_lock(home, safe_run_id) as lock_path:
        atomic_write_json(
            _evidence_path(home, safe_run_id),
            scrubbed_evidence,
            mode=0o600,
            lock_path=lock_path,
        )
    return scrubbed_evidence


def human_override_unlock(
    state_home: str | Path,
    run_id: str,
    reason: str,
) -> dict[str, Any]:
    """Local human operator override to unlock Edit when justified (blocked for agents by action_guard)."""
    safe_run_id = validate_run_id(run_id)
    clean_reason = str(reason or "").strip()
    if not clean_reason:
        raise ValueError("Human override requires a non-empty --reason")

    home = Path(state_home)
    pol_path = _policy_path(home, safe_run_id)
    task_type = "bugfix"
    task_id = ""
    if pol_path.is_file():
        try:
            pol = json.loads(pol_path.read_text(encoding="utf-8"))
            if isinstance(pol, dict):
                if pol.get("task_type") in TASK_TYPES:
                    task_type = str(pol["task_type"])
                task_id = str(pol.get("task_id", ""))
        except (OSError, ValueError, json.JSONDecodeError):
            pass

    evidence = {
        "schema_version": 1,
        "run_id": safe_run_id,
        "task_id": task_id,
        "task_type": task_type,
        "status": "HUMAN_OVERRIDE",
        "reason": clean_reason,
        "human_override": True,
        "unlocked": True,
        "recorded_at": _utc_now_iso(),
    }
    scrubbed = scrubber.scrub_obj(evidence)
    with run_state_lock(home, safe_run_id) as lock_path:
        atomic_write_json(
            _evidence_path(home, safe_run_id),
            scrubbed,
            mode=0o600,
            lock_path=lock_path,
        )
    return scrubbed


def _main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Muse Cipher host repro_gate operator CLI")
    sub = parser.add_subparsers(dest="subcmd", required=True)
    p_unlock = sub.add_parser("unlock", help="Human operator override unlock")
    p_unlock.add_argument("--human-override", action="store_true", required=True)
    p_unlock.add_argument("--run-id", required=True)
    p_unlock.add_argument("--reason", required=True)
    p_unlock.add_argument("--state-home", default=None)

    args = parser.parse_args(argv)
    if args.subcmd == "unlock":
        state_home = Path(args.state_home).expanduser() if args.state_home else resolve_state_home()
        result = human_override_unlock(state_home, args.run_id, args.reason)
        print(json.dumps(result, ensure_ascii=False))
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(_main())
