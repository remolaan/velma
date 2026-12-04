"""Queries for generated report artifacts."""
from __future__ import annotations

import sqlite3
from typing import Any

from .common import require_run_id, row_to_dict


def list_reports(
    conn: sqlite3.Connection,
    run_id: int | None = None,
    *,
    kind: str | None = None,
    limit: int = 200,
) -> list[dict[str, Any]]:
    run_id = require_run_id(conn, run_id)
    where = "run_id = ?"
    params: list[Any] = [run_id]
    if kind:
        where += " AND kind = ?"
        params.append(kind)
    rows = conn.execute(
        f"SELECT * FROM reports WHERE {where} ORDER BY generated_at DESC, filename ASC "
        "LIMIT ?",
        [*params, max(1, min(int(limit), 1000))],
    ).fetchall()
    return [report for row in rows if (report := row_to_dict(row)) is not None]


def get_report(
    conn: sqlite3.Connection,
    run_id: int | None,
    filename: str,
) -> dict[str, Any] | None:
    run_id = require_run_id(conn, run_id)
    row = conn.execute(
        "SELECT * FROM reports WHERE run_id = ? AND filename = ?",
        (run_id, filename),
    ).fetchone()
    return row_to_dict(row)
