"""Shared helpers for the read-only SQLite repository layer."""
from __future__ import annotations

import json
import sqlite3
from typing import Any


def row_to_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
    return dict(row) if row is not None else None


def json_value(raw: Any, default: Any) -> Any:
    """Decode a JSON column, falling back to ``default`` for missing/bad values."""
    if raw is None:
        return default
    if isinstance(raw, (dict, list, int, float, bool)):
        return raw
    try:
        return json.loads(raw)
    except (TypeError, ValueError):
        return default


def artifact(
    conn: sqlite3.Connection,
    run_id: int,
    name: str,
    default: Any = None,
) -> Any:
    """Read one secondary JSON payload from the ``artifacts`` table."""
    row = conn.execute(
        "SELECT json FROM artifacts WHERE run_id = ? AND name = ?",
        (run_id, name),
    ).fetchone()
    if row is None:
        return default
    return json_value(row["json"], default)


def active_run_id(conn: sqlite3.Connection) -> int | None:
    row = conn.execute(
        "SELECT id FROM runs WHERE active = 1 LIMIT 1"
    ).fetchone()
    return int(row["id"]) if row else None


def resolve_run_id(conn: sqlite3.Connection, run_id: int | None = None) -> int | None:
    return int(run_id) if run_id is not None else active_run_id(conn)


def require_run_id(conn: sqlite3.Connection, run_id: int | None = None) -> int:
    resolved = resolve_run_id(conn, run_id)
    if resolved is None:
        raise LookupError("No active analysis run")
    return resolved


def page_window(
    limit: int = 50, offset: int = 0, max_limit: int = 1000
) -> tuple[int, int]:
    """Clamp user-supplied pagination values."""
    try:
        limit = int(limit)
    except (TypeError, ValueError):
        limit = 50
    try:
        offset = int(offset)
    except (TypeError, ValueError):
        offset = 0
    return max(1, min(limit, max_limit)), max(0, offset)


def like(value: str) -> str:
    return f"%{value}%"
