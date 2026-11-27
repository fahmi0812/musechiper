"""Host-mediated tools and zero-cost local collectors for Muse Cipher."""

from __future__ import annotations

from cipher.action_interface.tools.collectors import read_file_lines, rg_search
from cipher.action_interface.tools.fetch_web import fetch_url
from cipher.action_interface.tools.host_read import read_artifact, read_run_log

TOOL_CATALOG = [
    {
        "name": "read_run_log",
        "summary": "Host-mediated confined reader for .tmp/run_logs/{tainted,clean}/ log files.",
        "path": "cipher/action_interface/tools/host_read.py",
        "keywords": ["log", "run_log", "taint", "confined", "host_read", "stdout"],
        "schema": {
            "basename": "str (plain filename only)",
            "workspace": "Path",
            "state_home": "Path",
            "run_id": "str",
            "bucket": "Optional[Literal['clean', 'tainted']]",
            "max_chars": "int = 4000",
        },
    },
    {
        "name": "read_artifact",
        "summary": "Host-mediated confined reader for .muse-cipher/artifacts/{tainted,clean}/ outputs.",
        "path": "cipher/action_interface/tools/host_read.py",
        "keywords": ["artifact", "sidechat", "taint", "confined", "host_read"],
        "schema": {
            "basename": "str (plain filename only)",
            "workspace": "Path",
            "state_home": "Path",
            "run_id": "str",
            "bucket": "Optional[Literal['clean', 'tainted']]",
            "max_chars": "int = 4000",
        },
    },
    {
        "name": "fetch_url",
        "summary": "Host-mediated http/https web fetch wrapper with automatic sticky taint and scrubbing.",
        "path": "cipher/action_interface/tools/fetch_web.py",
        "keywords": ["fetch", "web", "http", "https", "url", "external", "taint"],
        "schema": {
            "url": "str (http or https only)",
            "workspace": "Path",
            "state_home": "Path",
            "run_id": "str",
            "timeout": "int = 10",
            "opener": "Optional[Callable]",
        },
    },
    {
        "name": "rg_search",
        "summary": "Zero-cost deterministic regex search across workspace files (rg with Python fallback).",
        "path": "cipher/action_interface/tools/collectors.py",
        "keywords": ["search", "grep", "rg", "regex", "collector", "local"],
        "schema": {
            "pattern": "str (regex)",
            "workspace": "Path",
            "glob": "Optional[str] = None",
            "max_matches": "int = 50",
        },
    },
    {
        "name": "read_file_lines",
        "summary": "Zero-cost deterministic line-range reader for workspace files.",
        "path": "cipher/action_interface/tools/collectors.py",
        "keywords": ["read", "slice", "lines", "file", "collector", "local"],
        "schema": {
            "path": "Path",
            "start": "int = 1",
            "end": "int = 100",
        },
    },
]

__all__ = [
    "TOOL_CATALOG",
    "read_run_log",
    "read_artifact",
    "fetch_url",
    "rg_search",
    "read_file_lines",
]
