"""Queries for TRAFFIC/THREAT correlation findings."""
from __future__ import annotations

import sqlite3
from typing import Any

from .common import artifact, json_value, page_window, require_run_id, row_to_dict
from .runs import run_meta


FINDING_SORTS = {
    "first": "first_ts",
    "last": "last_ts",
    "src": "src",
    "category": "category",
    "severity": "severity",
    "alerts": "alerts",
    "linked": "linked",
    "status": "status",
}


def decode_finding(row: sqlite3.Row | None) -> dict[str, Any] | None:
    finding = row_to_dict(row)
    if finding is None:
        return None
    finding["first"] = finding.get("first_ts")
    finding["last"] = finding.get("last_ts")
    finding["traffic"] = json_value(finding.pop("traffic_json", None), [])
    finding["threat"] = json_value(finding.pop("threat_json", None), [])
    return finding


def _where(
    run_id: int,
    category: str | None = None,
    status: str | None = None,
    src: str | None = None,
    severity: str | None = None,
) -> tuple[str, list[Any]]:
    clauses = ["run_id = ?"]
    params: list[Any] = [run_id]
    if category:
        clauses.append("category = ?")
        params.append(category)
    if status:
        clauses.append("status = ?")
        params.append(status)
    if src:
        clauses.append("src = ?")
        params.append(src)
    if severity:
        clauses.append("severity = ?")
        params.append(severity)
    return " AND ".join(clauses), params


def count_findings(
    conn: sqlite3.Connection,
    run_id: int | None = None,
    *,
    category: str | None = None,
    status: str | None = None,
    src: str | None = None,
    severity: str | None = None,
) -> int:
    run_id = require_run_id(conn, run_id)
    where, params = _where(run_id, category, status, src, severity)
    row = conn.execute(
        f"SELECT COUNT(*) AS n FROM correlation_findings WHERE {where}", params
    ).fetchone()
    return int(row["n"]) if row else 0


def list_findings(
    conn: sqlite3.Connection,
    run_id: int | None = None,
    *,
    category: str | None = None,
    status: str | None = None,
    src: str | None = None,
    severity: str | None = None,
    sort: str = "first",
    desc: bool = True,
    limit: int = 50,
    offset: int = 0,
) -> list[dict[str, Any]]:
    run_id = require_run_id(conn, run_id)
    where, params = _where(run_id, category, status, src, severity)
    order = FINDING_SORTS.get(sort, "first_ts")
    direction = "DESC" if desc else "ASC"
    limit, offset = page_window(limit, offset)
    rows = conn.execute(
        f"SELECT * FROM correlation_findings WHERE {where} "
        f"ORDER BY {order} {direction}, id {direction} LIMIT ? OFFSET ?",
        [*params, limit, offset],
    ).fetchall()
    return [finding for row in rows if (finding := decode_finding(row)) is not None]


def finding_page(
    conn: sqlite3.Connection,
    run_id: int | None = None,
    **kwargs: Any,
) -> dict[str, Any]:
    limit = kwargs.pop("limit", 50)
    offset = kwargs.pop("offset", 0)
    filters = {
        key: kwargs.get(key)
        for key in ("category", "status", "src", "severity")
    }
    total = count_findings(conn, run_id, **filters)
    items = list_findings(conn, run_id, limit=limit, offset=offset, **kwargs)
    return {"items": items, "total": total, "limit": limit, "offset": offset}


def findings_for_source(
    conn: sqlite3.Connection,
    run_id: int | None,
    src: str,
    *,
    limit: int = 100,
) -> list[dict[str, Any]]:
    return list_findings(conn, run_id, src=src, limit=limit)


def status_counts(conn: sqlite3.Connection, run_id: int | None = None) -> dict[str, int]:
    run_id = require_run_id(conn, run_id)
    return {
        row["status"]: int(row["n"])
        for row in conn.execute(
            "SELECT status, COUNT(*) AS n FROM correlation_findings "
            "WHERE run_id = ? GROUP BY status ORDER BY n DESC",
            (run_id,),
        )
    }


def category_counts(
    conn: sqlite3.Connection,
    run_id: int | None = None,
    *,
    status: str | None = None,
) -> list[dict[str, Any]]:
    run_id = require_run_id(conn, run_id)
    where = "run_id = ?"
    params: list[Any] = [run_id]
    if status:
        where += " AND status = ?"
        params.append(status)
    return [
        {
            "category": row["category"],
            "status": row["status"],
            "count": int(row["n"]),
        }
        for row in conn.execute(
            "SELECT category, status, COUNT(*) AS n FROM correlation_findings "
            f"WHERE {where} GROUP BY category, status ORDER BY category, status",
            params,
        )
    ]


def _correlation_payload(
    conn: sqlite3.Connection,
    run_id: int,
) -> dict[str, Any]:
    payload = artifact(conn, run_id, "correlation", {}) or {}
    if not isinstance(payload, dict):
        return {}
    return payload


def categories(conn: sqlite3.Connection, run_id: int | None = None) -> list[dict[str, Any]]:
    run_id = require_run_id(conn, run_id)
    payload = _correlation_payload(conn, run_id)
    found = payload.get("categories", [])
    return found if isinstance(found, list) else []


def correlation_meta(conn: sqlite3.Connection, run_id: int | None = None) -> dict[str, Any]:
    run_id = require_run_id(conn, run_id)
    meta = run_meta(conn, run_id)
    payload = _correlation_payload(conn, run_id)
    payload_meta = payload.get("meta", {}) if isinstance(payload, dict) else {}
    if isinstance(payload_meta, dict):
        meta.update(payload_meta)
    return meta


def load_correlation(
    conn: sqlite3.Connection,
    run_id: int | None = None,
) -> dict[str, Any] | None:
    """Return the correlation shape used by the current pages."""
    run_id = require_run_id(conn, run_id)
    payload = _correlation_payload(conn, run_id)
    findings = list_findings(conn, run_id, limit=1000)
    if not findings and not payload:
        return None

    result = dict(payload) if payload else {}
    result["meta"] = correlation_meta(conn, run_id)
    result["findings"] = findings
    result.setdefault("categories", [])
    result.setdefault("alert_timeline", [])
    result.setdefault("severity", {})
    return result
