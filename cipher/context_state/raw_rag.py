"""L2 Read-Only BM25-FTS5 Baseline Retrieval for Muse Cipher."""

from __future__ import annotations

from pathlib import Path
import re
import sqlite3
from typing import Any

from cipher.context_state import ledger
from cipher.context_state.home_resolver import TAINT_CLEAN, TAINT_EXTERNAL
from cipher.context_state.io_safe import connect_sqlite_wal, validate_run_id

RETRIEVAL_MODE = "bm25-fts5-baseline"
MAX_TOP_K = 5

_TOKEN_RE = re.compile(r"\w+", flags=re.UNICODE)


def _sanitize_fts5_query(query: str) -> str | None:
    """Convert arbitrary user query into safe quoted FTS5 OR expression."""
    if not isinstance(query, str) or not query.strip():
        return None
    tokens = _TOKEN_RE.findall(query)
    if not tokens:
        return None
    seen: set[str] = set()
    quoted: list[str] = []
    for tok in tokens:
        low = tok.casefold()
        if low in seen:
            continue
        seen.add(low)
        quoted.append(f'"{tok}"')
    return " OR ".join(quoted)


def search_ledger(
    state_home: str | Path,
    query: str,
    *,
    top_k: int = 5,
    max_chars: int = 6000,
    run_id: str | None = None,
    include_tainted: bool = True,
) -> dict[str, Any]:
    """Read-only BM25-FTS5 search over L2 ledger with FileNotFoundError .jsonl.gz fallback."""
    effective_top_k = max(0, min(int(top_k), MAX_TOP_K))
    effective_max_chars = max(0, int(max_chars))
    safe_run_id = validate_run_id(run_id) if run_id is not None else None

    fts_query = _sanitize_fts5_query(query)
    db_path = ledger.tx_index_db_path(state_home)
    if effective_top_k == 0 or effective_max_chars == 0 or fts_query is None or not db_path.is_file():
        return {
            "retrieval_mode": RETRIEVAL_MODE,
            "query": query,
            "top_k": effective_top_k,
            "any_tainted": False,
            "hits": [],
        }

    sql = [
        "SELECT",
        "    tx_fts.tx_id,",
        "    tx_fts.run_id,",
        "    tx_fts.role,",
        "    tx_index.taint_state,",
        "    bm25(tx_fts) AS score,",
        "    snippet(tx_fts, 3, '[', ']', '...', 24) AS fts_snippet,",
        "    tx_index.created_at,",
        "    tx_index.file_path,",
        "    tx_index.line_no",
        "FROM tx_fts",
        "JOIN tx_index ON tx_index.tx_id = tx_fts.tx_id",
        "WHERE tx_fts MATCH ?",
    ]
    params: list[Any] = [fts_query]

    if safe_run_id is not None:
        sql.append("  AND tx_fts.run_id = ?")
        params.append(safe_run_id)
    if not include_tainted:
        sql.append("  AND tx_index.taint_state = ?")
        params.append(TAINT_CLEAN)

    sql.append("ORDER BY score ASC, tx_index.created_at DESC")
    sql.append("LIMIT ?")
    params.append(effective_top_k)

    conn = connect_sqlite_wal(db_path)
    try:
        try:
            rows = conn.execute("\n".join(sql), params).fetchall()
        except sqlite3.OperationalError:
            rows = []
    finally:
        conn.close()

    hits: list[dict[str, Any]] = []
    remaining_chars = effective_max_chars

    for row in rows:
        if remaining_chars <= 0:
            break
        row_tx_id = row[0]
        record = ledger.read_tx_record(state_home, row_tx_id)
        if record is None:
            continue

        full_content = str(record["content"])
        if len(full_content) > remaining_chars:
            if remaining_chars > 3:
                bounded_content = full_content[: remaining_chars - 3] + "..."
            else:
                bounded_content = full_content[:remaining_chars]
            remaining_chars = 0
        else:
            bounded_content = full_content
            remaining_chars -= len(bounded_content)

        raw_snippet = str(row[5] or "")
        if len(raw_snippet) > len(bounded_content):
            snippet_text = bounded_content
        else:
            snippet_text = raw_snippet

        hits.append(
            {
                "tx_id": record["tx_id"],
                "run_id": record["run_id"],
                "role": record["role"],
                "taint_state": record["taint_state"],
                "score": float(row[4]),
                "created_at": record["created_at"],
                "file_path": record["file_path"],
                "line_no": int(record["line_no"]),
                "snippet": snippet_text,
                "content": bounded_content,
            }
        )

    any_tainted = any(h["taint_state"] == TAINT_EXTERNAL for h in hits)
    return {
        "retrieval_mode": RETRIEVAL_MODE,
        "query": query,
        "top_k": effective_top_k,
        "any_tainted": any_tainted,
        "hits": hits,
    }
