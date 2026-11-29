#!/usr/bin/env python3
"""muse-connectors.py — Optional Connectors manager for Muse Cipher ($0 Spend Cap + Sticky Taint + Vault).

Stdlib-only CLI safe to run from either the repository (`tools/muse-connectors.py`)
or standalone from `~/workspace/tools/muse-connectors.py`.

Subcommands:
  list | status [--json]
  notify --event {install,update} [--json] [--dry-run]
  connect <id> [--credentials-file PATH] [--rss-feeds CSV] [--non-interactive]
  skip [<id> | --all]
  reauth <id> [--credentials-file PATH]
  doctor [--json]
  run <id> [--method ...] [--tool ...] [--args-json ...] [--max-chars N] [--dry-run] ...
"""

from __future__ import annotations

import argparse
import datetime
import json
import math
import os
import pathlib
import re
import shutil
import stat
import subprocess
import sys
import urllib.error
import urllib.request
from typing import Any, Callable, Mapping

TAINT_EXTERNAL = "TAINT_EXTERNAL"
DEFAULT_MAX_CHARS = 12000
OAUTH_TESTING_WARN_DAYS = 6

# --- Optional Muse Cipher scrubber / stdout_guard import with stdlib fallback ---
_SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
_REPO_CANDIDATE = _SCRIPT_DIR.parent
if (_REPO_CANDIDATE / "cipher" / "action_interface" / "scrubber.py").is_file():
    if str(_REPO_CANDIDATE) not in sys.path:
        sys.path.insert(0, str(_REPO_CANDIDATE))

try:
    from cipher.action_interface import scrubber as _cipher_scrubber  # type: ignore
except ImportError:  # pragma: no cover - exercised when running standalone outside repo
    _cipher_scrubber = None

try:
    from cipher.action_interface import stdout_guard as _cipher_stdout_guard  # type: ignore
except ImportError:  # pragma: no cover - exercised when running standalone outside repo
    _cipher_stdout_guard = None


REDACTED_SECRET = "[REDACTED:secret]"
REDACTED_PEOPLE = "[REDACTED:people]"
REDACTED_VAULT = "[REDACTED:vault]"

_SECRET_KEYS = {
    "password",
    "passwd",
    "token",
    "secret",
    "api_key",
    "apikey",
    "api-key",
    "access_token",
    "auth_token",
    "refresh_token",
    "session_token",
    "client_secret",
    "private_key",
    "bearer",
    "authorization",
}
_ENV_SECRET_SUBSTRINGS = ("KEY", "TOKEN", "SECRET", "PASS", "AUTH")
_ENV_DENYLIST_NAMES = {"SSH_AUTH_SOCK", "XAUTHORITY", "KEYMAP"}
_ENV_DENYLIST_SUFFIXES = ("_MODE", "_DIR", "_PATH")

_SECRET_VALUE_RES = [
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:\\n|[^\n])*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[^\r\n]*"),
    re.compile(
        r"(?i)\b(api[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|session[_-]?token|"
        r"client[_-]?secret|private[_-]?key|password|passwd|secret)\s*[:=]\s*"
        r"(?:\"[^\"\r\n]*\"|'[^'\r\n]*'|[^\s,;\]\}]+)"
    ),
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9\-_]{10,}"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}"),
    re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
]
_PEOPLE_RE = re.compile(r"(?:memory/)?people/[^\s\"'`,;\]]+")
_VAULT_RE = re.compile(r"[~.]?/?\.?config/muse/vault[^\s\"'`,;\]]*|vault/[^\s\"'`,;\]]+")
_ENTROPY_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+/_-]{20,}={0,2}")
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_HEX_HASH_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")
_ULID_RE = re.compile(r"^[0-7][0-9A-HJKMNP-TV-Z]{25}$")


def _shannon_entropy(token: str) -> float:
    if not token:
        return 0.0
    length = len(token)
    counts: dict[str, int] = {}
    for ch in token:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_excluded_high_entropy(token: str) -> bool:
    if _UUID_RE.match(token) or _HEX_HASH_RE.match(token) or _ULID_RE.match(token):
        return True
    if token.startswith("/") and token.count("/") >= 2:
        return True
    return False


def _active_env_secrets(env: Mapping[str, str]) -> list[str]:
    values: list[str] = []
    for name, val in env.items():
        if not isinstance(val, str) or len(val) < 12:
            continue
        upper = name.upper()
        if upper in _ENV_DENYLIST_NAMES or upper.endswith(_ENV_DENYLIST_SUFFIXES):
            continue
        if any(sub in upper for sub in _ENV_SECRET_SUBSTRINGS):
            values.append(val)
    values.sort(key=len, reverse=True)
    return values


def _fallback_scrub_text(text: str, *, env: Mapping[str, str] | None = None) -> str:
    if not text:
        return text
    environ = os.environ if env is None else env
    s = text
    home = os.path.expanduser("~")
    if home and home != "~" and home in s:
        s = s.replace(home, "~")
    for secret_val in _active_env_secrets(environ):
        if secret_val in s:
            s = s.replace(secret_val, REDACTED_SECRET)
    s = _VAULT_RE.sub(REDACTED_VAULT, s)
    s = _PEOPLE_RE.sub(REDACTED_PEOPLE, s)
    for rx in _SECRET_VALUE_RES:
        s = rx.sub(REDACTED_SECRET, s)

    def _repl(match: re.Match[str]) -> str:
        tok = match.group(0)
        if _is_excluded_high_entropy(tok):
            return tok
        if _shannon_entropy(tok) >= 4.5:
            return REDACTED_SECRET
        return tok

    return _ENTROPY_CANDIDATE_RE.sub(_repl, s)


def _fallback_scrub_obj(obj: Any, *, env: Mapping[str, str] | None = None) -> Any:
    if isinstance(obj, str):
        return _fallback_scrub_text(obj, env=env)
    if isinstance(obj, dict):
        out: dict[Any, Any] = {}
        for k, v in obj.items():
            clean_key = _fallback_scrub_text(k, env=env) if isinstance(k, str) else k
            lk = str(k).strip().lower()
            if lk in _SECRET_KEYS:
                out[clean_key] = REDACTED_SECRET
            elif lk == "people":
                out[clean_key] = REDACTED_PEOPLE
            else:
                out[clean_key] = _fallback_scrub_obj(v, env=env)
        return out
    if isinstance(obj, list):
        return [_fallback_scrub_obj(v, env=env) for v in obj]
    if isinstance(obj, tuple):
        return tuple(_fallback_scrub_obj(v, env=env) for v in obj)
    return obj


def scrub_text(text: str, *, env: Mapping[str, str] | None = None) -> str:
    if _cipher_scrubber is not None:
        return _cipher_scrubber.scrub_text(text, env=env)
    return _fallback_scrub_text(text, env=env)


def scrub_obj(obj: Any, *, env: Mapping[str, str] | None = None) -> Any:
    if _cipher_scrubber is not None:
        return _cipher_scrubber.scrub_obj(obj, env=env)
    return _fallback_scrub_obj(obj, env=env)


def _utc_now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def _utc_now_iso() -> str:
    return _utc_now().isoformat(timespec="seconds").replace("+00:00", "Z")


def _parse_iso_utc(raw: str | None) -> datetime.datetime | None:
    if not raw or not isinstance(raw, str):
        return None
    s = raw.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return dt.astimezone(datetime.timezone.utc)


def resolve_home(home_arg: str | None = None) -> pathlib.Path:
    if home_arg:
        return pathlib.Path(home_arg).expanduser()
    return pathlib.Path.home()


def resolve_config_path(config_arg: str | None = None, home: pathlib.Path | None = None) -> pathlib.Path:
    if config_arg:
        return pathlib.Path(config_arg).expanduser()
    candidates = [
        _SCRIPT_DIR / "connectors.json",
        _SCRIPT_DIR.parent / "config" / "connectors.json",
    ]
    if home is not None:
        candidates.extend([
            home / "workspace" / "tools" / "connectors.json",
            home / "muse-rsi" / "config" / "connectors.json",
            home / "workspace" / "muse-rsi" / "config" / "connectors.json",
        ])
    for cand in candidates:
        if cand.is_file():
            return cand
    raise FileNotFoundError(
        "connectors.json not found (checked --config, script dir, ../config/, ~/muse-rsi/config/)"
    )


def muse_config_dir(home: pathlib.Path) -> pathlib.Path:
    return home / ".config" / "muse"


def vault_root_dir(home: pathlib.Path) -> pathlib.Path:
    return muse_config_dir(home) / "vault"


def connector_vault_dir(home: pathlib.Path, connector_id: str) -> pathlib.Path:
    return vault_root_dir(home) / connector_id


def state_file_path(home: pathlib.Path) -> pathlib.Path:
    return muse_config_dir(home) / "connectors_state.json"


def notice_file_path(home: pathlib.Path) -> pathlib.Path:
    return muse_config_dir(home) / "pending_connector_notice.json"


def load_catalog(config_path: pathlib.Path) -> dict[str, Any]:
    data = json.loads(config_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("connectors"), list):
        raise ValueError(f"invalid connectors catalog: {config_path}")
    return data


def catalog_map(catalog: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        c["id"]: c
        for c in sorted(catalog["connectors"], key=lambda x: (x.get("priority", 999), x.get("id", "")))
        if isinstance(c, dict) and c.get("id")
    }


def load_state(home: pathlib.Path) -> dict[str, Any]:
    path = state_file_path(home)
    if not path.is_file():
        return {"schema_version": 1, "catalog_version": None, "updated_at": None, "connectors": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return {"schema_version": 1, "catalog_version": None, "updated_at": None, "connectors": {}}
        if not isinstance(data.get("connectors"), dict):
            data["connectors"] = {}
        return data
    except (OSError, ValueError):
        return {"schema_version": 1, "catalog_version": None, "updated_at": None, "connectors": {}}


def _atomic_write_text(path: pathlib.Path, text: str, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.tmp.{os.getpid()}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(tmp, flags, mode)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
        os.chmod(path, mode)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _atomic_write_bytes(path: pathlib.Path, raw: bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.tmp.{os.getpid()}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(tmp, flags, mode)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
        os.chmod(path, mode)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def save_state(home: pathlib.Path, state: dict[str, Any]) -> None:
    state["schema_version"] = 1
    state["updated_at"] = _utc_now_iso()
    cfg_dir = muse_config_dir(home)
    cfg_dir.mkdir(parents=True, exist_ok=True)
    _atomic_write_text(state_file_path(home), json.dumps(state, indent=2, ensure_ascii=False) + "\n", mode=0o600)


def ensure_vault_dir(home: pathlib.Path, connector_id: str) -> pathlib.Path:
    cfg = muse_config_dir(home)
    cfg.mkdir(parents=True, exist_ok=True)
    vroot = vault_root_dir(home)
    vroot.mkdir(parents=True, exist_ok=True)
    os.chmod(vroot, 0o700)
    cdir = connector_vault_dir(home, connector_id)
    cdir.mkdir(parents=True, exist_ok=True)
    os.chmod(cdir, 0o700)
    return cdir


def vault_is_configured(home: pathlib.Path, connector_id: str) -> bool:
    cdir = connector_vault_dir(home, connector_id)
    if not cdir.is_dir():
        return False
    for entry in cdir.iterdir():
        if entry.name.startswith("."):
            continue
        if entry.is_file() and not entry.is_symlink():
            return True
    return False


def _read_regular_non_symlink_bytes(src_path: pathlib.Path) -> bytes:
    if src_path.is_symlink():
        raise ValueError(f"refusing symlink credentials file: {src_path}")
    try:
        st = os.lstat(src_path)
    except FileNotFoundError as exc:
        raise ValueError(f"credentials file not found: {src_path}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"refusing symlink credentials file: {src_path}")
    if stat.S_ISFIFO(st.st_mode):
        raise ValueError(f"refusing FIFO/named pipe credentials file: {src_path}")
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"credentials path must be a regular file: {src_path}")

    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_nonblock = getattr(os, "O_NONBLOCK", 0)
    fd = os.open(src_path, os.O_RDONLY | o_nofollow | o_nonblock)
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise ValueError(f"credentials path must be a regular file: {src_path}")
        chunks: list[bytes] = []
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _safety_mode_summary(conn: dict[str, Any]) -> str:
    parts: list[str] = []
    flags = conn.get("default_flags") or {}
    if conn.get("read_only"):
        parts.append("read_only=true")
    if flags.get("no_spend") is True:
        parts.append("--no-spend")
    if flags.get("synthesize") is False:
        parts.append("synthesize=false")
    if flags.get("headless") is True:
        parts.append("headless")
    parts.append(f"taint={conn.get('taint_level', TAINT_EXTERNAL)}")
    parts.append(f"cap=${conn.get('spend_cap_usd', 0.0)}")
    return ", ".join(parts)


def _build_notice_payload(
    catalog: dict[str, Any],
    items: list[dict[str, Any]],
    event: str,
) -> dict[str, Any]:
    recommended = []
    optional = []
    for c in items:
        entry = {
            "id": c["id"],
            "name": c["name"],
            "priority": c.get("priority", 99),
            "cost_model": c.get("cost_model"),
            "spend_cap_usd": c.get("spend_cap_usd", 0.0),
            "safety_mode": _safety_mode_summary(c),
            "summary_id": c.get("summary_id", ""),
        }
        if c.get("recommended"):
            recommended.append(entry)
        else:
            optional.append(entry)
    return {
        "schema_version": 1,
        "catalog_version": catalog.get("catalog_version", "1.0.0"),
        "event": event,
        "generated_at": _utc_now_iso(),
        "pending_ids": [c["id"] for c in items],
        "recommended": recommended,
        "optional": optional,
        "commands": {
            "connect": "python3 ~/workspace/tools/muse-connectors.py connect <id>",
            "skip": "python3 ~/workspace/tools/muse-connectors.py skip <id>",
            "skip_all": "python3 ~/workspace/tools/muse-connectors.py skip --all",
            "status": "python3 ~/workspace/tools/muse-connectors.py status",
        },
    }


def _refresh_notice_file(home: pathlib.Path, catalog: dict[str, Any], state: dict[str, Any], event: str = "update") -> None:
    cmap = catalog_map(catalog)
    pending_items = [
        conn
        for cid, conn in cmap.items()
        if state.get("connectors", {}).get(cid, {}).get("status", "pending") == "pending"
    ]
    npath = notice_file_path(home)
    if not pending_items:
        npath.unlink(missing_ok=True)
        return
    payload = _build_notice_payload(catalog, pending_items, event=event)
    _atomic_write_text(npath, json.dumps(payload, indent=2, ensure_ascii=False) + "\n", mode=0o600)


def format_notification_block(payload: dict[str, Any]) -> str:
    lines = [
        "========================================================================",
        "MUSE NOTIFICATION — OPTIONAL CONNECTORS (SARAN KONEKSI)",
        f"Event: {payload.get('event')} | Catalog: v{payload.get('catalog_version')} | $0 Spend Cap + TAINT_EXTERNAL",
        "------------------------------------------------------------------------",
    ]
    rec = payload.get("recommended") or []
    opt = payload.get("optional") or []
    if rec:
        lines.append("Disarankan ($0):")
        for item in rec:
            lines.append(f"  * {item['id']} — {item['name']} [{item['safety_mode']}]")
            if item.get("summary_id"):
                lines.append(f"    {item['summary_id']}")
    if opt:
        lines.append("Opsional (Skip jika tidak perlu):")
        for item in opt:
            lines.append(f"  * {item['id']} — {item['name']} [{item['safety_mode']}]")
            if item.get("summary_id"):
                lines.append(f"    {item['summary_id']}")
    lines.extend([
        "------------------------------------------------------------------------",
        "Pilih tindakan (Connect atau Skip — tidak ada yang diaktifkan otomatis):",
        "  Connect : python3 ~/workspace/tools/muse-connectors.py connect <id>",
        "  Skip 1  : python3 ~/workspace/tools/muse-connectors.py skip <id>",
        "  Skip all: python3 ~/workspace/tools/muse-connectors.py skip --all",
        "========================================================================",
    ])
    return "\n".join(lines)


def _update_auth_map(home: pathlib.Path, connector_id: str, conn: dict[str, Any], authenticated_at: str) -> None:
    auth_map = home / "memory" / "scenes" / "auth-map.md"
    if not auth_map.is_file():
        return
    try:
        text = auth_map.read_text(encoding="utf-8")
    except OSError:
        return
    line = (
        f"- `{connector_id}`: connected "
        f"(auth_mode={conn.get('auth_mode')}, vault=~/.config/muse/vault/{connector_id}/, "
        f"authenticated_at={authenticated_at})"
    )
    pattern = re.compile(rf"(?m)^-\s*`{re.escape(connector_id)}`:.*$")
    if pattern.search(text):
        new_text = pattern.sub(line, text)
    else:
        sep = "" if text.endswith("\n") else "\n"
        new_text = text + sep + line + "\n"
    auth_map.write_text(new_text, encoding="utf-8")


# --- Subcommand implementations ---

def cmd_status(args: argparse.Namespace, home: pathlib.Path, catalog: dict[str, Any]) -> int:
    state = load_state(home)
    cmap = catalog_map(catalog)
    rows = []
    for cid, conn in cmap.items():
        st_entry = state.get("connectors", {}).get(cid, {})
        status = st_entry.get("status", "pending")
        vault_state = "configured" if vault_is_configured(home, cid) else "missing"
        rows.append({
            "id": cid,
            "name": conn.get("name"),
            "priority": conn.get("priority"),
            "recommended": bool(conn.get("recommended", False)),
            "status": status,
            "vault": vault_state,
            "cost_model": conn.get("cost_model"),
            "spend_cap_usd": conn.get("spend_cap_usd", 0.0),
            "safety_mode": _safety_mode_summary(conn),
            "authenticated_at": st_entry.get("authenticated_at"),
        })
    if getattr(args, "json", False):
        print(json.dumps({"catalog_version": catalog.get("catalog_version"), "connectors": rows}, indent=2))
        return 0
    print(f"Optional Connectors (catalog v{catalog.get('catalog_version')}, home={home}):")
    for r in rows:
        tag = "Disarankan ($0)" if r["recommended"] else "Opsional"
        print(
            f"  [{r['status']:9s}] {r['id']:17s} | {tag:15s} | vault={r['vault']:10s} | {r['safety_mode']}"
        )
    return 0


def cmd_notify(args: argparse.Namespace, home: pathlib.Path, catalog: dict[str, Any]) -> int:
    event = args.event
    dry_run = bool(getattr(args, "dry_run", False))
    state = load_state(home)
    c_states = state.setdefault("connectors", {})
    cmap = catalog_map(catalog)

    newly_added: list[str] = []
    now_iso = _utc_now_iso()
    for cid in cmap:
        if cid not in c_states:
            c_states[cid] = {
                "status": "pending",
                "first_seen_at": now_iso,
            }
            newly_added.append(cid)

    state["catalog_version"] = catalog.get("catalog_version", "1.0.0")

    to_notify: list[dict[str, Any]] = []
    for cid, conn in cmap.items():
        st = c_states.get(cid, {}).get("status", "pending")
        if event == "install":
            if st == "pending":
                to_notify.append(conn)
        else:  # update
            if cid in newly_added or st == "pending":
                to_notify.append(conn)

    if to_notify:
        payload = _build_notice_payload(catalog, to_notify, event=event)
        if not dry_run:
            save_state(home, state)
            _atomic_write_text(
                notice_file_path(home),
                json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
                mode=0o600,
            )
        if getattr(args, "json", False):
            out = dict(payload)
            out["notified"] = payload["pending_ids"]
            out["dry_run"] = dry_run
            print(json.dumps(out, indent=2, ensure_ascii=False))
        else:
            print(format_notification_block(payload))
        return 0

    if not dry_run:
        save_state(home, state)
        notice_file_path(home).unlink(missing_ok=True)
    msg = "[connectors] semua konektor sudah diputuskan (connected/skipped) — tidak ada notifikasi baru."
    if getattr(args, "json", False):
        print(json.dumps({"event": event, "notified": [], "message": msg, "dry_run": dry_run}, indent=2))
    else:
        print(msg)
    return 0


def cmd_connect(args: argparse.Namespace, home: pathlib.Path, catalog: dict[str, Any]) -> int:
    cid = args.id
    cmap = catalog_map(catalog)
    if cid not in cmap:
        print(f"ERROR: unknown connector {cid!r}. Available: {', '.join(cmap)}", file=sys.stderr)
        return 2
    conn = cmap[cid]
    vdir = ensure_vault_dir(home, cid)
    state = load_state(home)
    c_states = state.setdefault("connectors", {})
    entry = c_states.setdefault(cid, {"status": "pending", "first_seen_at": _utc_now_iso()})
    now_iso = _utc_now_iso()

    cred_file = getattr(args, "credentials_file", None)
    rss_feeds = getattr(args, "rss_feeds", None)

    if cred_file:
        src = pathlib.Path(cred_file).expanduser()
        try:
            raw = _read_regular_non_symlink_bytes(src)
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        dest = vdir / "credentials.json"
        _atomic_write_bytes(dest, raw, mode=0o600)
        entry["status"] = "connected"
        entry["authenticated_at"] = now_iso
        entry["vault_configured"] = True
        save_state(home, state)
        _refresh_notice_file(home, catalog, state, event="connect")
        _update_auth_map(home, cid, conn, now_iso)
        print(
            f"[connectors] {cid} connected. Credentials saved securely to vault "
            f"(dir 0700, file 0600, authenticated_at={now_iso})."
        )
        return 0

    # Without --credentials-file
    if cid == "reach-news":
        if rss_feeds:
            feeds = [f.strip() for f in str(rss_feeds).split(",") if f.strip()]
            _atomic_write_text(
                vdir / "rss_feeds.json",
                json.dumps({"RSS_FEEDS": feeds}, indent=2) + "\n",
                mode=0o600,
            )
            entry["rss_feeds_count"] = len(feeds)
        entry["status"] = "connected"
        entry["authenticated_at"] = now_iso
        entry["vault_configured"] = vault_is_configured(home, cid)
        save_state(home, state)
        _refresh_notice_file(home, catalog, state, event="connect")
        _update_auth_map(home, cid, conn, now_iso)
        print(
            f"[connectors] reach-news connected (free_core_no_login, synthesize=false locked, "
            f"taint={TAINT_EXTERNAL})."
        )
        if rss_feeds:
            print(f"  RSS_FEEDS saved to vault ({entry['rss_feeds_count']} feed(s), chmod 0600).")
        return 0

    print(f"Setup instructions for {cid} ({conn.get('name')}):")
    for idx, step in enumerate(conn.get("setup_steps") or [], 1):
        print(f"  {idx}. {step}")
    if cid in ("google-classroom", "google-colab"):
        print(
            "  Tip: google-classroom dan google-colab dapat memakai 1 Google Cloud Project yang sama "
            "(mode OAuth Testing kedaluwarsa tiap 7 hari; refresh via `reauth`)."
        )
        print(
            f"  Setelah kredensial siap, jalankan: "
            f"python3 ~/workspace/tools/muse-connectors.py connect {cid} --credentials-file /path/to/credentials.json"
        )
    elif cid == "google-flow":
        print("  Perintah instalasi & login lokal:")
        print("    uv tool install gflow-cli")
        print("    gflow auth login --browser chrome")
        print("  Pengaman default: --no-spend terkunci keras ($0 Spend Cap).")
    for cav in conn.get("caveats") or []:
        print(f"  Caveat: {cav}")
    save_state(home, state)
    _refresh_notice_file(home, catalog, state, event="connect")
    return 0


def cmd_skip(args: argparse.Namespace, home: pathlib.Path, catalog: dict[str, Any]) -> int:
    skip_all = bool(getattr(args, "all", False))
    cid = getattr(args, "id", None)
    cmap = catalog_map(catalog)
    if not skip_all and not cid:
        print("ERROR: provide <id> or --all", file=sys.stderr)
        return 2
    if cid and cid not in cmap:
        print(f"ERROR: unknown connector {cid!r}. Available: {', '.join(cmap)}", file=sys.stderr)
        return 2

    state = load_state(home)
    c_states = state.setdefault("connectors", {})
    now_iso = _utc_now_iso()
    skipped_ids: list[str] = []

    if skip_all:
        for k in cmap:
            entry = c_states.setdefault(k, {"status": "pending", "first_seen_at": now_iso})
            if entry.get("status", "pending") == "pending":
                entry["status"] = "skipped"
                entry["skipped_at"] = now_iso
                skipped_ids.append(k)
    else:
        entry = c_states.setdefault(cid, {"status": "pending", "first_seen_at": now_iso})
        entry["status"] = "skipped"
        entry["skipped_at"] = now_iso
        skipped_ids.append(cid)

    state["catalog_version"] = catalog.get("catalog_version", "1.0.0")
    save_state(home, state)
    _refresh_notice_file(home, catalog, state, event="skip")
    print(f"[connectors] skipped: {', '.join(skipped_ids) if skipped_ids else '(none pending)'}")
    return 0


def cmd_reauth(args: argparse.Namespace, home: pathlib.Path, catalog: dict[str, Any]) -> int:
    cid = args.id
    cmap = catalog_map(catalog)
    if cid not in cmap:
        print(f"ERROR: unknown connector {cid!r}", file=sys.stderr)
        return 2
    conn = cmap[cid]
    if cid not in ("google-classroom", "google-colab"):
        print(f"ERROR: reauth is intended for OAuth connectors (google-classroom, google-colab), got {cid!r}", file=sys.stderr)
        return 2
    cred_file = getattr(args, "credentials_file", None)
    if cred_file:
        vdir = ensure_vault_dir(home, cid)
        src = pathlib.Path(cred_file).expanduser()
        try:
            raw = _read_regular_non_symlink_bytes(src)
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        _atomic_write_bytes(vdir / "credentials.json", raw, mode=0o600)
        state = load_state(home)
        c_states = state.setdefault("connectors", {})
        entry = c_states.setdefault(cid, {"status": "connected", "first_seen_at": _utc_now_iso()})
        now_iso = _utc_now_iso()
        entry["status"] = "connected"
        entry["authenticated_at"] = now_iso
        entry["vault_configured"] = True
        save_state(home, state)
        _refresh_notice_file(home, catalog, state, event="reauth")
        _update_auth_map(home, cid, conn, now_iso)
        print(f"[connectors] {cid} OAuth token refreshed in vault (0600); 7-day Testing timer reset ({now_iso}).")
        return 0

    print(f"OAuth reauth for {cid} (Google OAuth Testing expires every 7 days):")
    print("  1. Re-authorize your Desktop OAuth client (shared GCP project with google-classroom/google-colab).")
    print(f"  2. Save the refreshed JSON/token to vault (chmod 0600) and reset the 7-day timer:")
    print(f"     python3 ~/workspace/tools/muse-connectors.py reauth {cid} --credentials-file /path/to/new_token.json")
    return 0


def cmd_doctor(args: argparse.Namespace, home: pathlib.Path, catalog: dict[str, Any]) -> int:
    state = load_state(home)
    cmap = catalog_map(catalog)
    warnings: list[str] = []
    checks: list[dict[str, Any]] = []

    vroot = vault_root_dir(home)
    if vroot.exists():
        mode = stat.S_IMODE(os.stat(vroot).st_mode)
        ok = (mode & 0o077) == 0
        if not ok:
            warnings.append(f"vault root {vroot} permissions {oct(mode)} too permissive (expected 0o700)")
        checks.append({"check": "vault_root_perms", "path": str(vroot), "mode": oct(mode), "ok": ok})

    for cid, conn in cmap.items():
        st_entry = state.get("connectors", {}).get(cid, {})
        status = st_entry.get("status", "pending")
        cdir = connector_vault_dir(home, cid)
        if cdir.exists():
            dmode = stat.S_IMODE(os.stat(cdir).st_mode)
            if (dmode & 0o077) != 0:
                warnings.append(f"vault dir {cdir} permissions {oct(dmode)} too permissive (expected 0o700)")
            checks.append({"check": f"vault_dir:{cid}", "mode": oct(dmode), "ok": (dmode & 0o077) == 0})
            for f in cdir.iterdir():
                if f.is_file() and not f.is_symlink():
                    fmode = stat.S_IMODE(os.stat(f).st_mode)
                    if (fmode & 0o177) != 0:
                        warnings.append(f"vault file {f} permissions {oct(fmode)} too permissive (expected 0o600)")
                    checks.append({"check": f"vault_file:{cid}/{f.name}", "mode": oct(fmode), "ok": (fmode & 0o177) == 0})

        expiry_days = conn.get("token_expiry_days_testing")
        if status == "connected" and expiry_days and st_entry.get("authenticated_at"):
            dt = _parse_iso_utc(st_entry.get("authenticated_at"))
            if dt is not None:
                age_days = (_utc_now() - dt).total_seconds() / 86400.0
                near_expiry = age_days >= OAUTH_TESTING_WARN_DAYS
                if near_expiry:
                    warnings.append(
                        f"{cid}: OAuth Testing token age {age_days:.1f}d >= {OAUTH_TESTING_WARN_DAYS}d "
                        f"— run `muse-connectors.py reauth {cid}`"
                    )
                checks.append({
                    "check": f"oauth_age:{cid}",
                    "age_days": round(age_days, 2),
                    "ok": not near_expiry,
                })

    binaries = {name: shutil.which(name) for name in ("npx", "uv", "uvx", "gflow", "reach-mcp")}
    if getattr(args, "json", False):
        print(json.dumps({
            "ok": len(warnings) == 0,
            "warnings": warnings,
            "checks": checks,
            "binaries": binaries,
        }, indent=2))
        return 0

    print("Muse Connectors Doctor:")
    print(f"  Warnings: {len(warnings)}")
    for w in warnings:
        print(f"  [WARN] {w}")
    print("  Host binaries (informational):")
    for b, path in binaries.items():
        print(f"    - {b}: {path or 'not found'}")
    return 0


# --- Runtime execution helpers + guards ($0 Spend Cap + TAINT_EXTERNAL + scrubbing) ---

_MUTATING_CLASSROOM_VERBS = (
    "create",
    "update",
    "delete",
    "remove",
    "submit",
    "turn_in",
    "post",
    "patch",
    "put",
    "write",
    "modify",
    "grade",
    "set_",
    "add_",
    "send_",
    "enroll",
    "unenroll",
    "archive",
    "publish",
)
_ALLOWED_CLASSROOM_PREFIXES = (
    "get_",
    "list_",
    "export_",
    "read_",
    "view_",
    "check_",
    "search_",
    "fetch_",
)


def is_readonly_classroom_tool(tool_name: str) -> bool:
    name = (tool_name or "").strip().lower()
    if not name:
        return False
    if any(verb in name for verb in _MUTATING_CLASSROOM_VERBS):
        return False
    return name.startswith(_ALLOWED_CLASSROOM_PREFIXES)


def _spend_cap_usd(env: Mapping[str, str] | None = None) -> float:
    environ = os.environ if env is None else env
    raw = str(environ.get("MUSE_CIPHER_SPEND_CAP_USD", "0")).strip()
    try:
        return float(raw)
    except ValueError:
        return 0.0


def _load_colab_token(home: pathlib.Path) -> str | None:
    vdir = connector_vault_dir(home, "google-colab")
    for fname in ("credentials.json", "token.json"):
        p = vdir / fname
        if p.is_file() and not p.is_symlink():
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if isinstance(data, dict):
                for key in ("access_token", "token", "oauth_token"):
                    val = data.get(key)
                    if isinstance(val, str) and val.strip():
                        return val.strip()
    return None


def _load_reach_rss_feeds(home: pathlib.Path) -> list[str]:
    p = connector_vault_dir(home, "reach-news") / "rss_feeds.json"
    if p.is_file() and not p.is_symlink():
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("RSS_FEEDS"), list):
                return [str(x) for x in data["RSS_FEEDS"] if str(x).strip()]
        except (OSError, ValueError):
            pass
    env_feeds = os.environ.get("RSS_FEEDS", "")
    return [f.strip() for f in env_feeds.split(",") if f.strip()]


def _truncate_data(scrubbed_data: Any, max_chars: int) -> tuple[Any, bool]:
    if max_chars <= 0:
        return "", True
    serialized = json.dumps(scrubbed_data, ensure_ascii=False)
    if len(serialized) <= max_chars:
        return scrubbed_data, False
    suffix = "...[truncated]"
    keep = max(0, max_chars - len(suffix) - 2)
    if isinstance(scrubbed_data, str):
        return scrubbed_data[:keep] + suffix, True
    return serialized[:keep] + suffix, True


def make_envelope(
    *,
    ok: bool,
    connector: str,
    data: Any = None,
    error: str | None = None,
    max_chars: int = DEFAULT_MAX_CHARS,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    scrubbed_data = scrub_obj(data, env=env)
    scrubbed_err = scrub_text(error, env=env) if error else None
    bounded_data, truncated = _truncate_data(scrubbed_data, max_chars)
    if scrubbed_err and len(scrubbed_err) > max_chars:
        scrubbed_err = scrubbed_err[:max(0, max_chars - 15)] + "...[truncated]"
        truncated = True
    return {
        "ok": bool(ok),
        "connector": connector,
        "taint": TAINT_EXTERNAL,
        "scrubbed": True,
        "truncated": truncated,
        "data": bounded_data,
        "error": scrubbed_err,
    }


def _parse_jsonrpc_body(raw_text: str) -> dict[str, Any]:
    text = raw_text.strip()
    if not text:
        return {}
    if text.startswith("{"):
        return json.loads(text)
    # SSE fallback (text/event-stream)
    last_obj: dict[str, Any] = {}
    for line in text.splitlines():
        if line.startswith("data:"):
            payload = line[5:].strip()
            if payload and payload != "[DONE]":
                try:
                    obj = json.loads(payload)
                    if isinstance(obj, dict):
                        last_obj = obj
                except ValueError:
                    continue
    if last_obj:
        return last_obj
    return json.loads(text)


def run_google_colab(
    *,
    home: pathlib.Path,
    conn: dict[str, Any],
    method: str = "tools/list",
    tool: str | None = None,
    args_dict: dict[str, Any] | None = None,
    max_chars: int = DEFAULT_MAX_CHARS,
    opener: Callable[..., Any] | None = None,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    endpoint = conn.get("endpoint_or_package") or "https://colaboratory.googleapis.com/mcp"
    params: dict[str, Any]
    if method == "initialize":
        params = {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "muse-connectors", "version": "1.0.0"},
        }
    elif method == "tools/list":
        params = dict(args_dict or {})
    elif method == "tools/call":
        if not tool:
            return make_envelope(
                ok=False,
                connector="google-colab",
                error="--tool is required when --method tools/call",
                max_chars=max_chars,
                env=env,
            )
        params = {"name": tool, "arguments": dict(args_dict or {})}
    else:
        return make_envelope(
            ok=False,
            connector="google-colab",
            error=f"unsupported JSON-RPC method: {method}",
            max_chars=max_chars,
            env=env,
        )

    rpc_payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params,
    }
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "User-Agent": "muse-connectors/1.0",
    }
    token = _load_colab_token(home)
    if token:
        headers["Authorization"] = f"Bearer {token}"

    req = urllib.request.Request(
        endpoint,
        data=json.dumps(rpc_payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    transport = opener or urllib.request.urlopen
    try:
        with transport(req, timeout=30) as resp:
            raw_bytes = resp.read()
        parsed = _parse_jsonrpc_body(raw_bytes.decode("utf-8", errors="replace"))
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return make_envelope(
            ok=False,
            connector="google-colab",
            error=f"Colab MCP request failed: {exc}",
            max_chars=max_chars,
            env=env,
        )

    if isinstance(parsed, dict) and parsed.get("error"):
        return make_envelope(
            ok=False,
            connector="google-colab",
            data=parsed,
            error=f"JSON-RPC error: {parsed['error']}",
            max_chars=max_chars,
            env=env,
        )
    result = parsed.get("result") if isinstance(parsed, dict) and "result" in parsed else parsed
    return make_envelope(
        ok=True,
        connector="google-colab",
        data={"endpoint": endpoint, "method": method, "result": result},
        max_chars=max_chars,
        env=env,
    )


def _build_direct_env(
    env: Mapping[str, str] | None = None,
    *,
    use_proxy: bool = False,
) -> dict[str, str]:
    child_env = dict(os.environ if env is None else env)
    if not use_proxy:
        for key in [
            k for k in child_env
            if k.lower().endswith("_proxy") and k.lower() != "no_proxy"
        ]:
            child_env.pop(key, None)
        child_env["NO_PROXY"] = "*"
        child_env["no_proxy"] = "*"
    return child_env


def run_reach_news(
    *,
    home: pathlib.Path,
    conn: dict[str, Any],
    tool: str | None = None,
    args_dict: dict[str, Any] | None = None,
    allow_llm_synthesis: bool = False,
    use_proxy: bool = False,
    dry_run: bool = False,
    max_chars: int = DEFAULT_MAX_CHARS,
    runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    call_args = dict(args_dict or {})
    cap = _spend_cap_usd(env)
    req_synth = call_args.get("synthesize")
    if req_synth is True or allow_llm_synthesis:
        if not (allow_llm_synthesis and cap > 0.0):
            return make_envelope(
                ok=False,
                connector="reach-news",
                error=(
                    "$0 Spend Cap violation: reach-news locks synthesize=false by default "
                    f"(MUSE_CIPHER_SPEND_CAP_USD={cap})."
                ),
                max_chars=max_chars,
                env=env,
            )
    else:
        call_args["synthesize"] = False

    defaults = conn.get("default_flags") or {}
    call_args.setdefault("max_chars_per_item", defaults.get("max_chars_per_item", 500))
    feeds = _load_reach_rss_feeds(home)

    binary = shutil.which("reach-mcp")
    cmd = [binary] if binary else ["uvx", "reach-mcp"]
    payload = {
        "command": cmd,
        "tool": tool or "search",
        "arguments": call_args,
        "rss_feeds": feeds,
        "use_proxy": bool(use_proxy),
    }
    if dry_run:
        return make_envelope(
            ok=True,
            connector="reach-news",
            data={"dry_run": True, "invocation": payload},
            max_chars=max_chars,
            env=env,
        )
    if runner is None and shutil.which(cmd[0]) is None:
        return make_envelope(
            ok=False,
            connector="reach-news",
            data={"invocation": payload},
            error=f"binary {cmd[0]!r} not found on PATH",
            max_chars=max_chars,
            env=env,
        )

    child_env = _build_direct_env(env, use_proxy=use_proxy)
    if feeds:
        child_env["RSS_FEEDS"] = ",".join(feeds)
    exec_fn = runner or subprocess.run
    proc = exec_fn(
        cmd,
        input=json.dumps({"tool": payload["tool"], "arguments": call_args}),
        capture_output=True,
        text=True,
        shell=False,
        timeout=60,
        env=child_env,
    )
    if proc.returncode != 0:
        return make_envelope(
            ok=False,
            connector="reach-news",
            data={"stdout": proc.stdout},
            error=proc.stderr or f"exit code {proc.returncode}",
            max_chars=max_chars,
            env=env,
        )
    return make_envelope(
        ok=True,
        connector="reach-news",
        data={"invocation": payload, "stdout": proc.stdout},
        max_chars=max_chars,
        env=env,
    )


def run_google_flow(
    *,
    home: pathlib.Path,
    conn: dict[str, Any],
    flow_args: list[str] | None = None,
    allow_spend: bool = False,
    dry_run: bool = False,
    max_chars: int = DEFAULT_MAX_CHARS,
    runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    cap = _spend_cap_usd(env)
    extra = list(flow_args or [])
    if allow_spend and cap <= 0.0:
        return make_envelope(
            ok=False,
            connector="google-flow",
            error=(
                f"$0 Spend Cap violation: --allow-spend refused while "
                f"MUSE_CIPHER_SPEND_CAP_USD={cap}."
            ),
            max_chars=max_chars,
            env=env,
        )

    cmd = ["gflow"] + extra
    if not allow_spend and "--no-spend" not in cmd:
        cmd.append("--no-spend")

    if dry_run:
        return make_envelope(
            ok=True,
            connector="google-flow",
            data={"dry_run": True, "command": cmd, "no_spend_enforced": not allow_spend},
            max_chars=max_chars,
            env=env,
        )
    if runner is None and shutil.which("gflow") is None:
        return make_envelope(
            ok=False,
            connector="google-flow",
            data={"command": cmd},
            error="binary 'gflow' not found on PATH (install with: uv tool install gflow-cli)",
            max_chars=max_chars,
            env=env,
        )

    exec_fn = runner or subprocess.run
    proc = exec_fn(
        cmd,
        capture_output=True,
        text=True,
        shell=False,
        timeout=120,
    )
    if proc.returncode != 0:
        return make_envelope(
            ok=False,
            connector="google-flow",
            data={"command": cmd, "stdout": proc.stdout},
            error=proc.stderr or f"exit code {proc.returncode}",
            max_chars=max_chars,
            env=env,
        )
    return make_envelope(
        ok=True,
        connector="google-flow",
        data={"command": cmd, "stdout": proc.stdout},
        max_chars=max_chars,
        env=env,
    )


def run_google_classroom(
    *,
    home: pathlib.Path,
    conn: dict[str, Any],
    tool: str | None = None,
    args_dict: dict[str, Any] | None = None,
    dry_run: bool = False,
    max_chars: int = DEFAULT_MAX_CHARS,
    runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    tool_name = (tool or "get_todo").strip()
    if not is_readonly_classroom_tool(tool_name):
        return make_envelope(
            ok=False,
            connector="google-classroom",
            error=f"read-only policy violation: non-read-only classroom tool {tool_name!r} rejected",
            max_chars=max_chars,
            env=env,
        )
    cmd = ["npx", "-y", "google-classroom-student-mcp"]
    payload = {"command": cmd, "tool": tool_name, "arguments": dict(args_dict or {}), "read_only": True}
    if dry_run:
        return make_envelope(
            ok=True,
            connector="google-classroom",
            data={"dry_run": True, "invocation": payload},
            max_chars=max_chars,
            env=env,
        )
    if runner is None and shutil.which("npx") is None:
        return make_envelope(
            ok=False,
            connector="google-classroom",
            data={"invocation": payload},
            error="binary 'npx' not found on PATH",
            max_chars=max_chars,
            env=env,
        )

    exec_fn = runner or subprocess.run
    rpc_req = json.dumps({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": tool_name, "arguments": dict(args_dict or {})},
    })
    proc = exec_fn(
        cmd,
        input=rpc_req + "\n",
        capture_output=True,
        text=True,
        shell=False,
        timeout=60,
    )
    if proc.returncode != 0:
        return make_envelope(
            ok=False,
            connector="google-classroom",
            data={"invocation": payload, "stdout": proc.stdout},
            error=proc.stderr or f"exit code {proc.returncode}",
            max_chars=max_chars,
            env=env,
        )
    return make_envelope(
        ok=True,
        connector="google-classroom",
        data={"invocation": payload, "stdout": proc.stdout},
        max_chars=max_chars,
        env=env,
    )


def cmd_run(args: argparse.Namespace, home: pathlib.Path, catalog: dict[str, Any]) -> int:
    cid = args.id
    cmap = catalog_map(catalog)
    max_chars = getattr(args, "max_chars", DEFAULT_MAX_CHARS)
    if cid not in cmap:
        env = make_envelope(ok=False, connector=cid, error=f"unknown connector: {cid}", max_chars=max_chars)
        print(json.dumps(env, indent=2, ensure_ascii=False))
        return 2

    conn = cmap[cid]
    args_raw = getattr(args, "args_json", None)
    args_dict: dict[str, Any] = {}
    if args_raw:
        try:
            loaded = json.loads(args_raw)
            if not isinstance(loaded, dict):
                raise ValueError("--args-json must decode to a JSON object")
            args_dict = loaded
        except ValueError as exc:
            env = make_envelope(ok=False, connector=cid, error=f"invalid --args-json: {exc}", max_chars=max_chars)
            print(json.dumps(env, indent=2, ensure_ascii=False))
            return 2

    dry_run = bool(getattr(args, "dry_run", False))
    tool = getattr(args, "tool", None)

    if cid == "google-colab":
        env = run_google_colab(
            home=home,
            conn=conn,
            method=getattr(args, "method", "tools/list"),
            tool=tool,
            args_dict=args_dict,
            max_chars=max_chars,
        )
    elif cid == "reach-news":
        env = run_reach_news(
            home=home,
            conn=conn,
            tool=tool,
            args_dict=args_dict,
            allow_llm_synthesis=bool(getattr(args, "allow_llm_synthesis", False)),
            use_proxy=bool(getattr(args, "use_proxy", False)),
            dry_run=dry_run,
            max_chars=max_chars,
        )
    elif cid == "google-flow":
        flow_args = list(getattr(args, "flow_args", None) or [])
        if flow_args and flow_args[0] == "--":
            flow_args = flow_args[1:]
        env = run_google_flow(
            home=home,
            conn=conn,
            flow_args=flow_args,
            allow_spend=bool(getattr(args, "allow_spend", False)),
            dry_run=dry_run,
            max_chars=max_chars,
        )
    elif cid == "google-classroom":
        env = run_google_classroom(
            home=home,
            conn=conn,
            tool=tool,
            args_dict=args_dict,
            dry_run=dry_run,
            max_chars=max_chars,
        )
    else:
        env = make_envelope(ok=False, connector=cid, error=f"unsupported connector {cid}", max_chars=max_chars)

    print(json.dumps(env, indent=2, ensure_ascii=False))
    return 0 if env["ok"] else 1


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--home", default=argparse.SUPPRESS, help="Override home directory (default: ~)")
    common.add_argument("--config", default=argparse.SUPPRESS, help="Override path to connectors.json")

    ap = argparse.ArgumentParser(
        description="Muse Cipher Optional Connectors manager ($0 Spend Cap + Sticky Taint + Vault)",
        parents=[common],
    )
    sub = ap.add_subparsers(dest="command", required=True)

    for name in ("list", "status"):
        p = sub.add_parser(name, parents=[common], help="Show connector status")
        p.add_argument("--json", action="store_true")

    p_notify = sub.add_parser("notify", parents=[common], help="Evaluate & emit install/update connector notice")
    p_notify.add_argument("--event", choices=("install", "update"), required=True)
    p_notify.add_argument("--json", action="store_true")
    p_notify.add_argument("--dry-run", action="store_true")

    p_connect = sub.add_parser("connect", parents=[common], help="Connect/configure an optional connector")
    p_connect.add_argument("id")
    p_connect.add_argument("--credentials-file", default=None)
    p_connect.add_argument("--rss-feeds", default=None)
    p_connect.add_argument("--non-interactive", action="store_true")

    p_skip = sub.add_parser("skip", parents=[common], help="Skip one or all pending connectors")
    p_skip.add_argument("id", nargs="?", default=None)
    p_skip.add_argument("--all", action="store_true")

    p_reauth = sub.add_parser("reauth", parents=[common], help="Refresh OAuth Testing token for classroom/colab")
    p_reauth.add_argument("id")
    p_reauth.add_argument("--credentials-file", default=None)

    p_doc = sub.add_parser("doctor", parents=[common], help="Check vault perms, OAuth age, and binaries")
    p_doc.add_argument("--json", action="store_true")

    p_run = sub.add_parser("run", parents=[common], help="Execute a connector with $0 guard + scrubbing")
    p_run.add_argument("id")
    p_run.add_argument("--method", choices=("initialize", "tools/list", "tools/call"), default="tools/list")
    p_run.add_argument("--tool", default=None)
    p_run.add_argument("--args-json", default=None)
    p_run.add_argument("--max-chars", type=int, default=DEFAULT_MAX_CHARS)
    p_run.add_argument("--dry-run", action="store_true")
    p_run.add_argument("--allow-llm-synthesis", action="store_true")
    p_run.add_argument("--allow-spend", action="store_true")
    p_run.add_argument(
        "--use-proxy",
        action="store_true",
        default=False,
        help="Keep proxy env vars when running reach-news (proxy is disabled by default so search does not fail)",
    )

    return ap


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if "--" in raw_argv:
        sep = raw_argv.index("--")
        head_argv, tail_argv = raw_argv[:sep], raw_argv[sep + 1 :]
    else:
        head_argv, tail_argv = raw_argv, []

    args, unknown = ap.parse_known_args(head_argv)
    if args.command != "run" and (unknown or tail_argv):
        ap.error(f"unrecognized arguments: {' '.join(unknown + tail_argv)}")
    if args.command == "run":
        args.flow_args = unknown + tail_argv
    home = resolve_home(getattr(args, "home", None))
    config_path = resolve_config_path(getattr(args, "config", None), home=home)
    catalog = load_catalog(config_path)

    cmd = args.command
    if cmd in ("list", "status"):
        return cmd_status(args, home, catalog)
    if cmd == "notify":
        return cmd_notify(args, home, catalog)
    if cmd == "connect":
        return cmd_connect(args, home, catalog)
    if cmd == "skip":
        return cmd_skip(args, home, catalog)
    if cmd == "reauth":
        return cmd_reauth(args, home, catalog)
    if cmd == "doctor":
        return cmd_doctor(args, home, catalog)
    if cmd == "run":
        return cmd_run(args, home, catalog)
    ap.error(f"unknown command: {cmd}")
    return 2


if __name__ == "__main__":
    sys.exit(main())
