"""Unified secret and PII scrubber for Muse Cipher.

Applies recursive scrub-before-serialize sanitization before writing to disk
or returning text to agent context.
"""

from __future__ import annotations

import math
import os
import re
from typing import Any, Mapping

REDACTED_SECRET = "[REDACTED:secret]"
REDACTED_PEOPLE = "[REDACTED:people]"
REDACTED_VAULT = "[REDACTED:vault]"
REDACTED_LOCATION = "[REDACTED:location]"

SECRET_KEYS = {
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

ENV_SECRET_SUBSTRINGS = ("KEY", "TOKEN", "SECRET", "PASS", "AUTH")
ENV_DENYLIST_NAMES = {"SSH_AUTH_SOCK", "XAUTHORITY", "KEYMAP"}
ENV_DENYLIST_SUFFIXES = ("_MODE", "_DIR", "_PATH")

_PEM_RAW_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_PEM_ESCAPED_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:\\n|[^\n])*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_PEM_HEADER_FALLBACK_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[^\r\n]*")

SECRET_VALUE_RES = [
    _PEM_RAW_RE,
    _PEM_ESCAPED_RE,
    _PEM_HEADER_FALLBACK_RE,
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

PEOPLE_RE = re.compile(r"(?:memory/)?people/[^\s\"'`,;\]]+")
VAULT_RE = re.compile(r"[~.]?/?\.?config/muse/vault[^\s\"'`,;\]]*|vault/[^\s\"'`,;\]]+")

LOCATION_TOKENS = [
    "Asia/Jakarta",
    "Jakarta",
    "Bandung",
    "Surabaya",
    "Medan",
    "Bekasi",
    "Tangerang",
    "Depok",
    "Semarang",
    "Palembang",
    "Makassar",
    "Bogor",
    "Batam",
    "Pekanbaru",
    "Yogyakarta",
    "Yogya",
    "Malang",
    "Solo",
    "Denpasar",
    "Balikpapan",
    "Bali",
    "Jawa Barat",
    "Jawa Timur",
    "Jawa Tengah",
    "Sumatera",
    "Sulawesi",
    "Kalimantan",
]
LOCATION_RES = [
    re.compile(r"\b" + re.escape(tok) + r"\b", re.IGNORECASE) for tok in LOCATION_TOKENS
]
COORD_RE = re.compile(r"(?<![\w.])-?\d{1,3}\.\d{4,}\s*,\s*-?\d{1,3}\.\d{4,}")

_ENTROPY_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+/_-]{20,}={0,2}")
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_HEX_HASH_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")
_ULID_RE = re.compile(r"^[0-7][0-9A-HJKMNP-TV-Z]{25}$")


def shannon_entropy(token: str) -> float:
    """Compute Shannon entropy (bits per character) of `token`."""
    if not token:
        return 0.0
    length = len(token)
    counts: dict[str, int] = {}
    for ch in token:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_excluded_high_entropy_token(token: str) -> bool:
    if _UUID_RE.match(token):
        return True
    if _HEX_HASH_RE.match(token):
        return True
    if _ULID_RE.match(token):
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
        if upper in ENV_DENYLIST_NAMES or upper.endswith(ENV_DENYLIST_SUFFIXES):
            continue
        if any(sub in upper for sub in ENV_SECRET_SUBSTRINGS):
            values.append(val)
    values.sort(key=len, reverse=True)
    return values


def _redact_high_entropy(text: str) -> str:
    def _repl(match: re.Match[str]) -> str:
        tok = match.group(0)
        if _is_excluded_high_entropy_token(tok):
            return tok
        if shannon_entropy(tok) >= 4.5:
            return REDACTED_SECRET
        return tok

    return _ENTROPY_CANDIDATE_RE.sub(_repl, text)


def scrub_text(text: str, *, env: Mapping[str, str] | None = None) -> str:
    """Redact secrets, active env values, PEM blocks, high-entropy tokens, vault, people, and locations."""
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

    s = VAULT_RE.sub(REDACTED_VAULT, s)
    s = PEOPLE_RE.sub(REDACTED_PEOPLE, s)

    for rx in SECRET_VALUE_RES:
        s = rx.sub(REDACTED_SECRET, s)

    s = _redact_high_entropy(s)

    for rx in LOCATION_RES:
        s = rx.sub(REDACTED_LOCATION, s)
    s = COORD_RE.sub(REDACTED_LOCATION, s)
    return s


def scrub_obj(obj: Any, *, env: Mapping[str, str] | None = None) -> Any:
    """Recursively scrub `dict`, `list`, `tuple`, and `str` before serialization."""
    if isinstance(obj, str):
        return scrub_text(obj, env=env)
    if isinstance(obj, dict):
        out: dict[Any, Any] = {}
        for k, v in obj.items():
            clean_key = scrub_text(k, env=env) if isinstance(k, str) else k
            lk = str(k).strip().lower()
            if lk in SECRET_KEYS:
                out[clean_key] = REDACTED_SECRET
            elif lk == "people":
                out[clean_key] = REDACTED_PEOPLE
            else:
                out[clean_key] = scrub_obj(v, env=env)
        return out
    if isinstance(obj, list):
        return [scrub_obj(v, env=env) for v in obj]
    if isinstance(obj, tuple):
        return tuple(scrub_obj(v, env=env) for v in obj)
    return obj
