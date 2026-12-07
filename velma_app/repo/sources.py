"""Queries for source dossiers."""
from __future__ import annotations

import sqlite3
from typing import Any

from .common import json_value, like, page_window, require_run_id, row_to_dict


SOURCE_JSON_FIELDS = {
    "flags_json": "flags",
    "top_ports_json": "top_ports",
    "top_apps_json": "top_apps",
    "top_dst_json": "top_dst",
    "end_reasons_json": "end_reasons",
    "actions_json": "actions",
    "protos_json": "protos",
    "beacons_json": "beacons",
    "chain_json": "chain",
    "series_json": "series",
    "dossier_json": "dossier",
}

SORTS = {
    "src": "src",
    "country": "country",
    "label": "label",
    "risk": "risk",
    "sessions": "sessions",
    "bytes": "bytes",
    "packets": "packets",
    "inbound": "inbound",
    "first_seen": "first_seen",
    "last_seen": "last_seen",
    "duration_min": "duration_min",
    "uniq_dports": "uniq_dports",
    "port_entropy": "port_entropy",
    "rowid": "rowid",
}


def decode_source(row: sqlite3.Row | None) -> dict[str, Any] | None:
    source = row_to_dict(row)
    if source is None:
        return None
    dossier = json_value(source.pop("dossier_json", None), {})
    merged: dict[str, Any] = dict(dossier) if isinstance(dossier, dict) else {}
    merged.update(source)
    merged.pop("dossier", None)
    for column, key in SOURCE_JSON_FIELDS.items():
        if column == "dossier_json":
            continue
        merged[key] = json_value(merged.pop(column, None), [])
    return merged


def _where(
    run_id: int,
    q: str | None = None,
    country: str | None = None,
    label: str | None = None,
    min_risk: float | None = None,
    max_risk: float | None = None,
) -> tuple[str, list[Any]]:
    clauses = ["run_id = ?"]
    params: list[Any] = [run_id]
    if q:
        clauses.append(
            "(src LIKE ? OR country LIKE ? OR label LIKE ? OR top_port_service LIKE ?)"
        )
        needle = like(q)
        params.extend([needle, needle, needle, needle])
    if country:
        clauses.append("country = ?")
        params.append(country)
    if label:
        clauses.append("label = ?")
        params.append(label)
    if min_risk is not None:
        clauses.append("risk >= ?")
        params.append(float(min_risk))
    if max_risk is not None:
        clauses.append("risk <= ?")
        params.append(float(max_risk))
    return " AND ".join(clauses), params


def count_sources(
    conn: sqlite3.Connection,
    run_id: int | None = None,
    *,
    q: str | None = None,
    country: str | None = None,
    label: str | None = None,
    min_risk: float | None = None,
    max_risk: float | None = None,
) -> int:
    run_id = require_run_id(conn, run_id)
    where, params = _where(run_id, q, country, label, min_risk, max_risk)
    row = conn.execute(f"SELECT COUNT(*) AS n FROM sources WHERE {where}", params).fetchone()
    return int(row["n"]) if row else 0


def list_sources(
    conn: sqlite3.Connection,
    run_id: int | None = None,
    *,
    q: str | None = None,
    country: str | None = None,
    label: str | None = None,
    min_risk: float | None = None,
    max_risk: float | None = None,
    sort: str = "risk",
    desc: bool = True,
    limit: int = 100,
    offset: int = 0,
    max_limit: int = 1000,
) -> list[dict[str, Any]]:
    run_id = require_run_id(conn, run_id)
    where, params = _where(run_id, q, country, label, min_risk, max_risk)
    order = SORTS.get(sort, "risk")
    direction = "DESC" if desc else "ASC"
    limit, offset = page_window(limit, offset, max_limit=max_limit)
    rows = conn.execute(
        f"SELECT * FROM sources WHERE {where} "
        f"ORDER BY {order} {direction}, src ASC LIMIT ? OFFSET ?",
        [*params, limit, offset],
    ).fetchall()
    return [source for row in rows if (source := decode_source(row)) is not None]


def source_page(
    conn: sqlite3.Connection,
    run_id: int | None = None,
    **kwargs: Any,
) -> dict[str, Any]:
    limit = kwargs.pop("limit", 100)
    offset = kwargs.pop("offset", 0)
    total = count_sources(
        conn,
        run_id,
        q=kwargs.get("q"),
        country=kwargs.get("country"),
        label=kwargs.get("label"),
        min_risk=kwargs.get("min_risk"),
        max_risk=kwargs.get("max_risk"),
    )
    items = list_sources(conn, run_id, limit=limit, offset=offset, **kwargs)
    return {"items": items, "total": total, "limit": limit, "offset": offset}


def get_source(
    conn: sqlite3.Connection,
    run_id: int | None,
    src: str,
) -> dict[str, Any] | None:
    run_id = require_run_id(conn, run_id)
    row = conn.execute(
        "SELECT * FROM sources WHERE run_id = ? AND src = ?",
        (run_id, src),
    ).fetchone()
    return decode_source(row)


def source_options(conn: sqlite3.Connection, run_id: int | None = None) -> dict[str, list[str]]:
    run_id = require_run_id(conn, run_id)
    countries = [
        row["country"]
        for row in conn.execute(
            "SELECT DISTINCT country FROM sources "
            "WHERE run_id = ? AND country IS NOT NULL AND country != '' "
            "ORDER BY country",
            (run_id,),
        )
    ]
    labels = [
        row["label"]
        for row in conn.execute(
            "SELECT DISTINCT label FROM sources "
            "WHERE run_id = ? AND label IS NOT NULL AND label != '' "
            "ORDER BY label",
            (run_id,),
        )
    ]
    return {"countries": countries, "labels": labels}
