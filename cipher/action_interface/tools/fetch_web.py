"""Host-mediated web fetch wrapper (`fetch_url`) with automatic sticky taint."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Mapping
from urllib.parse import urlparse
import urllib.request

from cipher.action_interface import scrubber, stdout_guard
from cipher.context_state.home_resolver import raise_taint
from cipher.context_state.io_safe import validate_run_id

_ALLOWED_SCHEMES = {"http", "https"}


def _validate_url(url: str) -> str:
    if not isinstance(url, str) or not url.strip():
        raise ValueError("URL must be a non-empty string")
    parsed = urlparse(url.strip())
    scheme = (parsed.scheme or "").lower()
    if scheme not in _ALLOWED_SCHEMES or not parsed.netloc:
        raise ValueError(f"Disallowed or invalid URL scheme (only http/https allowed): {url!r}")
    return url.strip()


def _invoke_opener(opener: Any, url: str, timeout: int) -> Any:
    if opener is None:
        return urllib.request.urlopen(url, timeout=timeout)
    if hasattr(opener, "open") and callable(opener.open):
        try:
            return opener.open(url, timeout=timeout)
        except TypeError:
            return opener.open(url)
    if callable(opener):
        try:
            return opener(url, timeout=timeout)
        except TypeError:
            return opener(url)
    raise TypeError(f"Unsupported opener type: {type(opener).__name__}")


def _read_response(resp: Any) -> tuple[int | None, str]:
    def _extract(obj: Any) -> tuple[int | None, str]:
        status = getattr(obj, "status", None)
        if status is None and hasattr(obj, "getcode") and callable(obj.getcode):
            try:
                status = obj.getcode()
            except Exception:
                status = None
        if hasattr(obj, "read") and callable(obj.read):
            raw = obj.read()
        elif isinstance(obj, (bytes, bytearray)):
            raw = bytes(obj)
        elif isinstance(obj, str):
            raw = obj.encode("utf-8")
        else:
            raw = str(obj).encode("utf-8")

        if isinstance(raw, (bytes, bytearray)):
            text = bytes(raw).decode("utf-8", errors="replace")
        else:
            text = str(raw)
        return status, text

    if hasattr(resp, "__enter__") and hasattr(resp, "__exit__"):
        with resp as entered:
            return _extract(entered)
    return _extract(resp)


def fetch_url(
    url: str,
    *,
    workspace: str | Path,
    state_home: str | Path,
    run_id: str,
    timeout: int = 10,
    opener: Callable[..., Any] | Any = None,
    env: Mapping[str, str] | None = None,
    max_chars: int = 500,
) -> dict[str, Any]:
    """Fetch `url` (http/https only), raise sticky taint immediately, scrub, and log via `stdout_guard`."""
    safe_url = _validate_url(url)
    safe_run_id = validate_run_id(run_id)
    ws = Path(workspace)
    home = Path(state_home)

    # Raise taint BEFORE reading external bytes so sticky taint is guaranteed even on partial/error response
    raise_taint(
        home,
        safe_run_id,
        workspace=ws,
        reason="external_fetch",
        source=safe_url,
    )

    resp = _invoke_opener(opener, safe_url, timeout)
    status, raw_body = _read_response(resp)

    # Re-assert taint after fetch as well (idempotent)
    raise_taint(
        home,
        safe_run_id,
        workspace=ws,
        reason="external_fetch",
        source=safe_url,
    )

    scrubbed = scrubber.scrub_text(raw_body, env=env)
    guarded = stdout_guard.capture_and_guard_output(
        output=scrubbed,
        workspace=ws,
        state_home=home,
        run_id=safe_run_id,
        label="fetch_web",
        max_chars=max_chars,
        env=env,
    )

    return {
        "url": safe_url,
        "status": status,
        "taint_state": guarded["taint_state"],
        "context_text": guarded["context_text"],
        "truncated": guarded["truncated"],
        "basename": guarded["basename"],
        "rel_path": guarded["rel_path"],
        "total_chars": guarded["total_chars"],
    }
