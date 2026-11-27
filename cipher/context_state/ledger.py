"""L2 Immutable Ledger + tx_index.sqlite + FTS5 + Atomic Archiving for Muse Cipher."""

from __future__ import annotations

import datetime
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import time
from typing import Any, Mapping

from cipher.action_interface.scrubber import scrub_obj, scrub_text
from cipher.context_state.home_resolver import TAINT_CLEAN, TAINT_EXTERNAL, read_taint
from cipher.context_state.io_safe import (
    connect_sqlite_wal,
    sidecar_lock,
    validate_run_id,
)

CROCKFORD_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
ULID_RE = re.compile(r"^[0-7][0-9A-HJKMNP-TV-Z]{25}$")
VALID_TAINT_STATES = {TAINT_CLEAN, TAINT_EXTERNAL}
_MONTH_FILE_RE = re.compile(r"^transcripts-(\d{4})-(\d{2})\.jsonl$")

_SCHEMA_SQL = (
    """
    CREATE TABLE IF NOT EXISTS tx_index (
        tx_id TEXT PRIMARY KEY,
        file_path TEXT NOT NULL,
        byte_offset INTEGER NOT NULL,
        line_no INTEGER NOT NULL,
        sha256 TEXT NOT NULL,
        taint_state TEXT NOT NULL CHECK (taint_state IN ('clean', 'tainted_external')),
        created_at TEXT NOT NULL,
        archived_at TEXT
    );
    """,
    """
    CREATE VIRTUAL TABLE IF NOT EXISTS tx_fts USING fts5(
        tx_id UNINDEXED,
        run_id,
        role,
        content,
        tokenize = 'porter unicode61'
    );
    """,
)


def ledger_dir(state_home: str | Path) -> Path:
    """Return `$STATE_HOME/ledger`."""
    return Path(state_home) / "ledger"


def ledger_lock_path(state_home: str | Path) -> Path:
    """Return persistent sidecar lock `$STATE_HOME/ledger/ledger.lock`."""
    return ledger_dir(state_home) / "ledger.lock"


def tx_index_db_path(state_home: str | Path) -> Path:
    """Return `$STATE_HOME/ledger/tx_index.sqlite`."""
    return ledger_dir(state_home) / "tx_index.sqlite"


def _ensure_ledger_dir(state_home: str | Path) -> Path:
    ldir = ledger_dir(state_home)
    ldir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(ldir, 0o700)
    except OSError:
        pass
    return ldir


def _open_db(state_home: str | Path) -> sqlite3.Connection:
    conn = connect_sqlite_wal(tx_index_db_path(state_home))
    for stmt in _SCHEMA_SQL:
        conn.execute(stmt)
    return conn


def _utc_now_iso() -> str:
    return (
        datetime.datetime.now(datetime.timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


def _parse_utc_datetime(ts_str: str) -> datetime.datetime:
    norm = ts_str.strip()
    if norm.endswith("Z"):
        norm = norm[:-1] + "+00:00"
    dt = datetime.datetime.fromisoformat(norm)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=datetime.timezone.utc)
    return dt.astimezone(datetime.timezone.utc)


def generate_ulid(ts_ms: int | None = None) -> str:
    """Generate a 26-char Crockford Base32 ULID compatible with scrubber._ULID_RE."""
    if ts_ms is None:
        ts_ms = time.time_ns() // 1_000_000
    if not isinstance(ts_ms, int) or ts_ms < 0 or ts_ms >= (1 << 48):
        raise ValueError(f"ts_ms out of 48-bit range: {ts_ms!r}")
    rand_bits = secrets.randbits(80)
    combined = (ts_ms << 80) | rand_bits
    chars = [CROCKFORD_ALPHABET[(combined >> (i * 5)) & 0x1F] for i in range(25, -1, -1)]
    return "".join(chars)


def _month_jsonl_path(state_home: str | Path, created_at: str) -> Path:
    dt_utc = _parse_utc_datetime(created_at)
    return ledger_dir(state_home) / f"transcripts-{dt_utc.strftime('%Y-%m')}.jsonl"


def _insert_index_and_fts(
    conn: sqlite3.Connection,
    *,
    tx_id: str,
    file_path: str,
    byte_offset: int,
    line_no: int,
    sha256_hex: str,
    taint_state: str,
    created_at: str,
    run_id: str,
    role: str,
    content: str,
) -> bool:
    cur = conn.execute(
        """
        INSERT OR IGNORE INTO tx_index (
            tx_id, file_path, byte_offset, line_no, sha256, taint_state, created_at, archived_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL)
        """,
        (tx_id, file_path, byte_offset, line_no, sha256_hex, taint_state, created_at),
    )
    if cur.rowcount == 1:
        conn.execute(
            "INSERT INTO tx_fts (tx_id, run_id, role, content) VALUES (?, ?, ?, ?)",
            (tx_id, run_id, role, content),
        )
        return True
    return False


def append_entry(
    state_home: str | Path,
    *,
    run_id: str,
    role: str,
    content: str,
    taint_state: str | None = None,
    metadata: dict[str, Any] | None = None,
    tx_id: str | None = None,
    created_at: str | None = None,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Scrub, append to monthly L2 JSONL, and index into tx_index + tx_fts under ledger.lock."""
    safe_run_id = validate_run_id(run_id)
    if not isinstance(role, str) or not role.strip():
        raise ValueError(f"Invalid role: {role!r}")
    if not isinstance(content, str):
        raise TypeError("content must be a str")

    home_path = Path(state_home)
    session_taint = read_taint(home_path, safe_run_id)
    if taint_state is None:
        effective_taint = session_taint
    else:
        if taint_state not in VALID_TAINT_STATES:
            raise ValueError(f"Invalid taint_state: {taint_state!r}")
        effective_taint = taint_state

    # Monotonic sticky taint lattice: session taint cannot be downgraded.
    if session_taint == TAINT_EXTERNAL:
        effective_taint = TAINT_EXTERNAL
    if effective_taint not in VALID_TAINT_STATES:
        effective_taint = TAINT_EXTERNAL

    entry_tx_id = tx_id if tx_id is not None else generate_ulid()
    entry_created_at = created_at if created_at is not None else _utc_now_iso()

    clean_content = scrub_text(content, env=env)
    clean_metadata = scrub_obj(metadata if metadata is not None else {}, env=env)

    record: dict[str, Any] = {
        "tx_id": entry_tx_id,
        "run_id": safe_run_id,
        "role": role,
        "content": clean_content,
        "taint_state": effective_taint,
        "created_at": entry_created_at,
        "metadata": clean_metadata,
    }
    json_payload = json.dumps(record, ensure_ascii=False)
    payload_bytes = json_payload.encode("utf-8")
    sha256_hex = hashlib.sha256(payload_bytes).hexdigest()
    line_bytes = payload_bytes + b"\n"

    _ensure_ledger_dir(home_path)
    lock_path = ledger_lock_path(home_path)
    jsonl_path = _month_jsonl_path(home_path, entry_created_at)

    with sidecar_lock(lock_path):
        fd = os.open(str(jsonl_path), os.O_RDWR | os.O_CREAT, 0o600)
        try:
            with os.fdopen(fd, "a+b") as fh:
                fh.seek(0)
                byte_offset = 0
                newline_count = 0
                while True:
                    chunk = fh.read(65536)
                    if not chunk:
                        break
                    byte_offset += len(chunk)
                    newline_count += chunk.count(b"\n")
                line_no = newline_count + 1
                fh.seek(0, os.SEEK_END)
                fh.write(line_bytes)
                fh.flush()
                os.fsync(fh.fileno())
        finally:
            try:
                os.chmod(jsonl_path, 0o600)
            except OSError:
                pass

        conn = _open_db(home_path)
        try:
            with conn:
                _insert_index_and_fts(
                    conn,
                    tx_id=entry_tx_id,
                    file_path=str(jsonl_path),
                    byte_offset=byte_offset,
                    line_no=line_no,
                    sha256_hex=sha256_hex,
                    taint_state=effective_taint,
                    created_at=entry_created_at,
                    run_id=safe_run_id,
                    role=role,
                    content=clean_content,
                )
        finally:
            conn.close()

    return {
        **record,
        "byte_offset": byte_offset,
        "line_no": line_no,
        "sha256": sha256_hex,
        "file_path": str(jsonl_path),
    }


def _is_valid_gzip(gz_path: Path) -> bool:
    try:
        with gzip.open(gz_path, "rb") as gz_fh:
            while gz_fh.read(65536):
                pass
        return True
    except (OSError, EOFError, gzip.BadGzipFile):
        return False


def _same_path(a: str | Path, b: str | Path) -> bool:
    pa = Path(a)
    pb = Path(b)
    if str(pa) == str(pb):
        return True
    try:
        return os.path.abspath(str(pa)) == os.path.abspath(str(pb)) or (
            os.path.realpath(str(pa)) == os.path.realpath(str(pb))
        )
    except OSError:
        return False


def _extract_jsonl_tx_ids(jsonl_path: Path) -> list[str] | None:
    tx_ids: list[str] = []
    try:
        with open(jsonl_path, "rb") as fh:
            for raw_line in fh:
                stripped = raw_line.rstrip(b"\r\n")
                if not stripped.strip():
                    continue
                obj = json.loads(stripped.decode("utf-8"))
                if not isinstance(obj, dict) or not isinstance(obj.get("tx_id"), str):
                    return None
                tx_ids.append(obj["tx_id"])
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    return tx_ids


def reconcile_ledger(state_home: str | Path) -> dict[str, int]:
    """Reconcile unindexed .jsonl tail entries and remove orphan .jsonl already archived to .jsonl.gz."""
    home_path = Path(state_home)
    ldir = _ensure_ledger_dir(home_path)
    lock_path = ledger_lock_path(home_path)

    indexed_missing = 0
    orphans_removed = 0

    with sidecar_lock(lock_path):
        conn = _open_db(home_path)
        try:
            for jsonl_path in sorted(ldir.glob("transcripts-*.jsonl")):
                if not jsonl_path.is_file():
                    continue

                gz_path = Path(f"{jsonl_path}.gz")
                if gz_path.is_file() and _is_valid_gzip(gz_path):
                    jsonl_tx_ids = _extract_jsonl_tx_ids(jsonl_path)
                    if jsonl_tx_ids is not None:
                        all_in_gz = True
                        for tid in jsonl_tx_ids:
                            row = conn.execute(
                                "SELECT file_path FROM tx_index WHERE tx_id = ?",
                                (tid,),
                            ).fetchone()
                            if row is None or not _same_path(row[0], gz_path):
                                all_in_gz = False
                                break
                        if all_in_gz:
                            os.unlink(jsonl_path)
                            orphans_removed += 1
                            continue

                with open(jsonl_path, "rb") as fh:
                    offset = 0
                    line_no = 0
                    with conn:
                        for raw_line in fh:
                            line_no += 1
                            current_offset = offset
                            offset += len(raw_line)
                            stripped = raw_line.rstrip(b"\r\n")
                            if not stripped.strip():
                                continue
                            try:
                                entry = json.loads(stripped.decode("utf-8"))
                            except (UnicodeDecodeError, json.JSONDecodeError):
                                continue
                            if not isinstance(entry, dict):
                                continue
                            tx_id = entry.get("tx_id")
                            run_id = entry.get("run_id")
                            role = entry.get("role")
                            content = entry.get("content")
                            taint_state = entry.get("taint_state")
                            created_at = entry.get("created_at")
                            if (
                                not isinstance(tx_id, str)
                                or not isinstance(run_id, str)
                                or not isinstance(role, str)
                                or not isinstance(content, str)
                                or taint_state not in VALID_TAINT_STATES
                                or not isinstance(created_at, str)
                            ):
                                continue

                            sha256_hex = hashlib.sha256(stripped).hexdigest()
                            inserted = _insert_index_and_fts(
                                conn,
                                tx_id=tx_id,
                                file_path=str(jsonl_path),
                                byte_offset=current_offset,
                                line_no=line_no,
                                sha256_hex=sha256_hex,
                                taint_state=taint_state,
                                created_at=created_at,
                                run_id=run_id,
                                role=role,
                                content=content,
                            )
                            if inserted:
                                indexed_missing += 1
        finally:
            conn.close()

    return {
        "indexed_missing": indexed_missing,
        "orphans_removed": orphans_removed,
    }


def init_ledger(state_home: str | Path, *, reconcile: bool = True) -> dict[str, int]:
    """Initialize L2 ledger directory/SQLite schema and optionally run startup reconciliation."""
    home_path = Path(state_home)
    _ensure_ledger_dir(home_path)
    if reconcile:
        return reconcile_ledger(home_path)
    with sidecar_lock(ledger_lock_path(home_path)):
        conn = _open_db(home_path)
        conn.close()
    return {"indexed_missing": 0, "orphans_removed": 0}


def archive_month_file(
    state_home: str | Path,
    jsonl_path: str | Path,
    *,
    archived_at: str | None = None,
) -> Path:
    """Atomically compress a monthly .jsonl ledger file to .jsonl.gz and update tx_index."""
    home_path = Path(state_home)
    src_path = Path(jsonl_path)
    if not src_path.is_file():
        raise FileNotFoundError(str(src_path))

    gz_path = Path(f"{src_path}.gz")
    tmp_gz = src_path.parent / f"{gz_path.name}.tmp.{os.getpid()}"

    # Step 1: Write gzip stream to tmp file -> flush + fsync + chmod 0o600
    fd = os.open(str(tmp_gz), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as raw_fh:
            with gzip.GzipFile(fileobj=raw_fh, mode="wb") as gz_fh:
                with open(src_path, "rb") as src_fh:
                    while True:
                        chunk = src_fh.read(65536)
                        if not chunk:
                            break
                        gz_fh.write(chunk)
            raw_fh.flush()
            os.fsync(raw_fh.fileno())
        os.chmod(tmp_gz, 0o600)
    except BaseException:
        try:
            tmp_gz.unlink()
        except OSError:
            pass
        raise

    # Step 2: Atomic os.replace to .jsonl.gz
    os.replace(tmp_gz, gz_path)
    try:
        os.chmod(gz_path, 0o600)
    except OSError:
        pass

    archived_ts = archived_at if archived_at is not None else _utc_now_iso()
    candidates = list(
        {
            str(src_path),
            os.path.abspath(str(src_path)),
            os.path.realpath(str(src_path)),
        }
    )
    placeholders = ",".join("?" for _ in candidates)

    # Steps 3-4: Hold ledger.lock during SQLite UPDATE and os.unlink(old .jsonl)
    with sidecar_lock(ledger_lock_path(home_path)):
        conn = _open_db(home_path)
        try:
            with conn:
                conn.execute(
                    f"UPDATE tx_index SET file_path = ?, archived_at = ? WHERE file_path IN ({placeholders})",
                    (str(gz_path), archived_ts, *candidates),
                )
        finally:
            conn.close()
        os.unlink(src_path)

    return gz_path


def archive_old_months(
    state_home: str | Path,
    *,
    older_than_days: int = 90,
    now: datetime.datetime | None = None,
) -> list[Path]:
    """Archive monthly transcripts-YYYY-MM.jsonl files whose month ended >= older_than_days ago."""
    home_path = Path(state_home)
    ldir = ledger_dir(home_path)
    if not ldir.is_dir():
        return []

    if now is None:
        now_utc = datetime.datetime.now(datetime.timezone.utc)
    elif now.tzinfo is None:
        now_utc = now.replace(tzinfo=datetime.timezone.utc)
    else:
        now_utc = now.astimezone(datetime.timezone.utc)

    cutoff = datetime.timedelta(days=older_than_days)
    archived: list[Path] = []

    for jsonl_path in sorted(ldir.glob("transcripts-*.jsonl")):
        match = _MONTH_FILE_RE.match(jsonl_path.name)
        if not match:
            continue
        year = int(match.group(1))
        month = int(match.group(2))
        if month == 12:
            month_end = datetime.datetime(year + 1, 1, 1, tzinfo=datetime.timezone.utc)
        else:
            month_end = datetime.datetime(year, month + 1, 1, tzinfo=datetime.timezone.utc)
        if (now_utc - month_end) > cutoff:
            archived.append(archive_month_file(home_path, jsonl_path))

    return archived


def _query_tx_index_row(state_home: Path, tx_id: str) -> dict[str, Any] | None:
    db_path = tx_index_db_path(state_home)
    if not db_path.is_file():
        return None
    conn = connect_sqlite_wal(db_path)
    try:
        try:
            row = conn.execute(
                """
                SELECT tx_id, file_path, byte_offset, line_no, sha256, taint_state, created_at, archived_at
                FROM tx_index
                WHERE tx_id = ?
                """,
                (tx_id,),
            ).fetchone()
        except sqlite3.OperationalError:
            return None
    finally:
        conn.close()
    if row is None:
        return None
    return {
        "tx_id": row[0],
        "file_path": row[1],
        "byte_offset": int(row[2]),
        "line_no": int(row[3]),
        "sha256": row[4],
        "taint_state": row[5],
        "created_at": row[6],
        "archived_at": row[7],
    }


def _read_line_from_ledger_file(
    file_path: Path,
    *,
    tx_id: str,
    byte_offset: int,
    line_no: int,
    expected_sha256: str,
) -> dict[str, Any] | None:
    opener = gzip.open if file_path.name.endswith(".gz") else open

    with opener(file_path, "rb") as fh:
        fh.seek(byte_offset)
        raw_line = fh.readline()
        if raw_line:
            stripped = raw_line.rstrip(b"\r\n")
            if stripped:
                try:
                    parsed = json.loads(stripped.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    parsed = None
                if isinstance(parsed, dict) and parsed.get("tx_id") == tx_id:
                    actual_sha = hashlib.sha256(stripped).hexdigest()
                    if actual_sha != expected_sha256:
                        raise ValueError(
                            f"SHA-256 mismatch for tx_id={tx_id} at {file_path}:{line_no}"
                        )
                    return parsed

        # Fallback scan within the same file by line_no / tx_id if offset shifted
        fh.seek(0)
        for cur_line_no, candidate in enumerate(fh, start=1):
            stripped = candidate.rstrip(b"\r\n")
            if not stripped:
                continue
            try:
                parsed = json.loads(stripped.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                continue
            if isinstance(parsed, dict) and parsed.get("tx_id") == tx_id:
                actual_sha = hashlib.sha256(stripped).hexdigest()
                if actual_sha != expected_sha256:
                    raise ValueError(
                        f"SHA-256 mismatch for tx_id={tx_id} at {file_path}:{cur_line_no}"
                    )
                return parsed
    return None


def read_tx_record(state_home: str | Path, tx_id: str) -> dict[str, Any] | None:
    """Read a transaction record by tx_id, with transparent FileNotFoundError fallback to .jsonl.gz."""
    home_path = Path(state_home)
    meta = _query_tx_index_row(home_path, tx_id)
    if meta is None:
        return None

    def _resolve(fp_str: str) -> Path:
        p = Path(fp_str)
        return p if p.is_absolute() else ledger_dir(home_path) / p

    primary_path = _resolve(meta["file_path"])
    resolved_path_str = str(primary_path)

    parsed: dict[str, Any] | None = None
    try:
        parsed = _read_line_from_ledger_file(
            primary_path,
            tx_id=tx_id,
            byte_offset=meta["byte_offset"],
            line_no=meta["line_no"],
            expected_sha256=meta["sha256"],
        )
    except FileNotFoundError:
        # Concurrent archive race: re-query tx_index first, then try <file_path>.gz fallback
        refreshed = _query_tx_index_row(home_path, tx_id)
        if refreshed is not None:
            meta = refreshed
            refreshed_path = _resolve(refreshed["file_path"])
            if refreshed_path != primary_path:
                try:
                    parsed = _read_line_from_ledger_file(
                        refreshed_path,
                        tx_id=tx_id,
                        byte_offset=meta["byte_offset"],
                        line_no=meta["line_no"],
                        expected_sha256=meta["sha256"],
                    )
                    resolved_path_str = str(refreshed_path)
                except FileNotFoundError:
                    parsed = None
        if parsed is None and not primary_path.name.endswith(".gz"):
            gz_fallback = Path(f"{primary_path}.gz")
            parsed = _read_line_from_ledger_file(
                gz_fallback,
                tx_id=tx_id,
                byte_offset=meta["byte_offset"],
                line_no=meta["line_no"],
                expected_sha256=meta["sha256"],
            )
            resolved_path_str = str(gz_fallback)

    if parsed is None:
        return None

    return {
        "tx_id": parsed["tx_id"],
        "run_id": parsed["run_id"],
        "role": parsed["role"],
        "content": parsed["content"],
        "taint_state": meta["taint_state"],
        "created_at": meta["created_at"],
        "metadata": parsed.get("metadata", {}),
        "file_path": resolved_path_str,
        "byte_offset": meta["byte_offset"],
        "line_no": meta["line_no"],
        "sha256": meta["sha256"],
        "archived_at": meta["archived_at"],
    }


def get_tx_taint(state_home: str | Path, tx_id: str) -> str | None:
    """Fast lookup of taint_state in tx_index for memory_store.py and citation_check.py."""
    meta = _query_tx_index_row(Path(state_home), tx_id)
    if meta is None:
        return None
    return str(meta["taint_state"])
