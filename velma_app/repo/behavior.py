"""Queries for behaviour cases."""
from __future__ import annotations

import sqlite3
from typing import Any

from .common import artifact, json_value, page_window, require_run_id, row_to_dict
from .runs import run_meta


SORTS = {
    "risk": "risk",
    "sessions": "sessions",
    "bytes": "bytes",
    "first": "first",
    "last": "last",
    "src": "src",
    "automation_score": "automation_score",
}


def decode_case(row: sqlite3.Row | None) -> dict[str, Any] | None:
    if row is None:
        return None
    case = row_to_dict(row) or {}
    payload = json_value(row["case_json"], {})
    if isinstance(payload, dict):
        case.update(payload)
    case.pop("case_json", None)
    case["evidence"] = json_value(row["evidence_json"], [])
    case["features"] = json_value(row["features_json"], {})
    case["chain"] = json_value(row["chain_json"], [])
    case.pop("evidence_json", None)
    case.pop("features_json", None)
    case.pop("chain_json", None)
    return case


def count_behavior_cases(conn: sqlite3.Connection, run_id: int | None = None) -> int:
    run_id = require_run_id(conn, run_id)
    row = conn.execute(
        "SELECT COUNT(*) AS n FROM behavior_cases WHERE run_id = ?", (run_id,)
    ).fetchone()
    return int(row["n"]) if row else 0


def list_behavior_cases(
    conn: sqlite3.Connection,
    run_id: int | None = None,
    *,
    sort: str = "risk",
    desc: bool = True,
    limit: int = 100,
    offset: int = 0,
    max_limit: int = 1000,
) -> list[dict[str, Any]]:
    run_id = require_run_id(conn, run_id)
    order = SORTS.get(sort, "risk")
    direction = "DESC" if desc else "ASC"
    limit, offset = page_window(limit, offset, max_limit=max_limit)
    rows = conn.execute(
        f"SELECT * FROM behavior_cases WHERE run_id = ? "
        f"ORDER BY {order} {direction}, src ASC LIMIT ? OFFSET ?",
        (run_id, limit, offset),
    ).fetchall()
    return [case for row in rows if (case := decode_case(row)) is not None]


def get_behavior_case(
    conn: sqlite3.Connection,
    run_id: int | None,
    src: str,
) -> dict[str, Any] | None:
    run_id = require_run_id(conn, run_id)
    row = conn.execute(
        "SELECT * FROM behavior_cases WHERE run_id = ? AND src = ?",
        (run_id, src),
    ).fetchone()
    return decode_case(row)


def load_behavior(
    conn: sqlite3.Connection,
    run_id: int | None = None,
) -> dict[str, Any] | None:
    run_id = require_run_id(conn, run_id)
    cases = list_behavior_cases(conn, run_id, limit=10000, max_limit=10000)
    payload = artifact(conn, run_id, "behavior_meta", {}) or {}
    if not cases and not payload:
        return None
    meta = run_meta(conn, run_id)
    if isinstance(payload, dict):
        meta.update(payload)
    return {"meta": meta, "cases": cases}
