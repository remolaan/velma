"""Queries for anomaly scores and model comparison payloads."""
from __future__ import annotations

import sqlite3
from typing import Any

from .common import artifact, json_value, page_window, require_run_id, row_to_dict
from .runs import run_meta


SORTS = {"score": "score", "src": "src", "rule_label": "rule_label"}


def decode_anomaly(row: sqlite3.Row | None) -> dict[str, Any] | None:
    anomaly = row_to_dict(row)
    if anomaly is None:
        return None
    anomaly["unusual"] = json_value(anomaly.pop("unusual_json", None), [])
    return anomaly


def list_anomalies(
    conn: sqlite3.Connection,
    run_id: int | None = None,
    *,
    min_score: float | None = None,
    sort: str = "score",
    desc: bool = True,
    limit: int = 100,
    offset: int = 0,
) -> list[dict[str, Any]]:
    run_id = require_run_id(conn, run_id)
    where = "run_id = ?"
    params: list[Any] = [run_id]
    if min_score is not None:
        where += " AND score >= ?"
        params.append(float(min_score))
    order = SORTS.get(sort, "score")
    direction = "DESC" if desc else "ASC"
    limit, offset = page_window(limit, offset)
    rows = conn.execute(
        f"SELECT * FROM anomalies WHERE {where} "
        f"ORDER BY {order} {direction}, src ASC LIMIT ? OFFSET ?",
        [*params, limit, offset],
    ).fetchall()
    return [anomaly for row in rows if (anomaly := decode_anomaly(row)) is not None]


def get_anomaly(
    conn: sqlite3.Connection,
    run_id: int | None,
    src: str,
) -> dict[str, Any] | None:
    run_id = require_run_id(conn, run_id)
    row = conn.execute(
        "SELECT * FROM anomalies WHERE run_id = ? AND src = ?",
        (run_id, src),
    ).fetchone()
    return decode_anomaly(row)


def load_models(
    conn: sqlite3.Connection,
    run_id: int | None = None,
) -> dict[str, Any] | None:
    run_id = require_run_id(conn, run_id)
    payload = artifact(conn, run_id, "models", None)
    if isinstance(payload, dict) and payload:
        return payload

    anomalies = list_anomalies(conn, run_id, limit=1000)
    if not anomalies:
        return None
    meta = run_meta(conn, run_id)
    meta.update({"positives": len(anomalies), "folds": None})
    return {
        "meta": meta,
        "anomalies": anomalies,
        "comparison": {},
        "importance": [],
    }
