"""Filtered and paginated event queries."""
from __future__ import annotations

import collections
import sqlite3
from dataclasses import dataclass
from typing import Any

from .common import like, page_window, require_run_id


EVENT_SORTS = {
    "ts": "ts",
    "src": "src",
    "dst": "dst",
    "dport": "dport",
    "sport": "sport",
    "proto": "proto",
    "app": "app",
    "action": "action",
    "bytes": "bytes",
    "elapsed": "elapsed",
    "end_reason": "end_reason",
    "rule": "rule",
}


@dataclass(frozen=True)
class EventFilters:
    src: str | None = None
    dst: str | None = None
    dport: str | None = None
    sport: str | None = None
    proto: str | None = None
    app: str | None = None
    action: str | None = None
    since: int | None = None
    until: int | None = None
    q: str | None = None
    ports: str | None = None


def parse_port_spec(spec: str | None) -> list[tuple[int, int]]:
    """Parse ``80,443,1000-2000`` into inclusive integer ranges."""
    if not spec:
        return []
    ranges: list[tuple[int, int]] = []
    for raw in spec.split(","):
        part = raw.strip()
        if not part:
            continue
        try:
            if "-" in part:
                low, high = part.split("-", 1)
                start, end = int(low), int(high)
                if start > end:
                    start, end = end, start
            else:
                start = end = int(part)
        except ValueError as exc:
            raise ValueError(f"Invalid port specification: {part}") from exc
        if start < 0 or end > 65535:
            raise ValueError(f"Port out of range: {part}")
        ranges.append((start, end))
    return ranges


def build_event_where(
    run_id: int,
    filters: EventFilters | None = None,
) -> tuple[str, list[Any]]:
    filters = filters or EventFilters()
    clauses = ["run_id = ?"]
    params: list[Any] = [run_id]

    if filters.src:
        clauses.append("src = ?")
        params.append(filters.src)
    if filters.dst:
        clauses.append("dst = ?")
        params.append(filters.dst)
    if filters.dport:
        clauses.append("dport = ?")
        params.append(filters.dport)
    if filters.sport:
        clauses.append("sport = ?")
        params.append(filters.sport)
    if filters.proto:
        clauses.append("proto = ?")
        params.append(filters.proto)
    if filters.app:
        clauses.append("app = ?")
        params.append(filters.app)
    if filters.action:
        clauses.append("action = ?")
        params.append(filters.action)
    if filters.since is not None:
        clauses.append("ts >= ?")
        params.append(int(filters.since))
    if filters.until is not None:
        clauses.append("ts <= ?")
        params.append(int(filters.until))
    if filters.q:
        needle = like(filters.q)
        clauses.append(
            "(src LIKE ? OR dst LIKE ? OR dport LIKE ? OR app LIKE ? "
            "OR action LIKE ? OR rule LIKE ?)"
        )
        params.extend([needle] * 6)

    port_ranges = parse_port_spec(filters.ports)
    if port_ranges:
        parts = []
        for start, end in port_ranges:
            parts.append("CAST(dport AS INTEGER) BETWEEN ? AND ?")
            params.extend([start, end])
        clauses.append("(" + " OR ".join(parts) + ")")

    return " AND ".join(clauses), params


def count_events(
    conn: sqlite3.Connection,
    run_id: int | None = None,
    filters: EventFilters | None = None,
) -> int:
    run_id = require_run_id(conn, run_id)
    where, params = build_event_where(run_id, filters)
    row = conn.execute(f"SELECT COUNT(*) AS n FROM events WHERE {where}", params).fetchone()
    return int(row["n"]) if row else 0


def query_events(
    conn: sqlite3.Connection,
    run_id: int | None = None,
    filters: EventFilters | None = None,
    *,
    limit: int = 100,
    offset: int = 0,
    sort: str = "ts",
    desc: bool = True,
) -> list[dict[str, Any]]:
    run_id = require_run_id(conn, run_id)
    where, params = build_event_where(run_id, filters)
    order = EVENT_SORTS.get(sort, "ts")
    direction = "DESC" if desc else "ASC"
    limit, offset = page_window(limit, offset)
    rows = conn.execute(
        f"SELECT * FROM events WHERE {where} "
        f"ORDER BY {order} {direction}, id {direction} LIMIT ? OFFSET ?",
        [*params, limit, offset],
    ).fetchall()
    return [dict(row) for row in rows]


def event_page(
    conn: sqlite3.Connection,
    run_id: int | None = None,
    filters: EventFilters | None = None,
    *,
    limit: int = 100,
    offset: int = 0,
    sort: str = "ts",
    desc: bool = True,
) -> dict[str, Any]:
    total = count_events(conn, run_id, filters)
    items = query_events(
        conn,
        run_id,
        filters,
        limit=limit,
        offset=offset,
        sort=sort,
        desc=desc,
    )
    return {
        "items": items,
        "total": total,
        "limit": limit,
        "offset": offset,
        "sort": sort,
        "desc": desc,
    }


def event_tuples(
    conn: sqlite3.Connection,
    run_id: int | None = None,
    filters: EventFilters | None = None,
    *,
    limit: int = 5000,
    offset: int = 0,
    sort: str = "ts",
    desc: bool = False,
) -> list[list[Any]]:
    """Return rows in the legacy PAN tuple order used by page renderers."""
    rows = query_events(
        conn,
        run_id,
        filters,
        limit=limit,
        offset=offset,
        sort=sort,
        desc=desc,
    )
    return [
        [
            row["ts"],
            row["dst"],
            row["dport"],
            row["sport"],
            row["proto"],
            row["app"],
            row["action"],
            row["bytes"],
            row["elapsed"],
            row["end_reason"],
            row["rule"],
        ]
        for row in rows
    ]


def source_events(
    conn: sqlite3.Connection,
    run_id: int | None,
    src: str,
    *,
    limit: int = 5000,
) -> list[list[Any]]:
    return event_tuples(
        conn,
        run_id,
        EventFilters(src=src),
        limit=limit,
        sort="ts",
        desc=False,
    )


def _distinct_count(conn: sqlite3.Connection, where: str, params: list[Any]) -> int:
    row = conn.execute(
        f"SELECT COUNT(DISTINCT src) AS n FROM events WHERE {where}", params
    ).fetchone()
    return int(row["n"]) if row else 0


def event_stats(
    conn: sqlite3.Connection,
    run_id: int | None = None,
    filters: EventFilters | None = None,
) -> dict[str, Any]:
    """Aggregate the event set into the counters used by the legacy pages."""
    run_id = require_run_id(conn, run_id)
    where, params = build_event_where(run_id, filters)

    total = conn.execute(
        f"SELECT COUNT(*) AS n, COALESCE(SUM(bytes), 0) AS b, "
        f"MIN(ts) AS first_ts, MAX(ts) AS last_ts FROM events WHERE {where}",
        params,
    ).fetchone()

    minutes = [
        [row["minute"], row["n"], row["bytes"], row["sources"]]
        for row in conn.execute(
            "SELECT strftime('%Y-%m-%d %H:%M', ts, 'unixepoch', 'localtime') AS minute, "
            "COUNT(*) AS n, COALESCE(SUM(bytes), 0) AS bytes, "
            "COUNT(DISTINCT src) AS sources "
            f"FROM events WHERE {where} GROUP BY minute ORDER BY minute",
            params,
        )
    ]

    ports = [
        (row["dport"], row["n"], row["bytes"], row["sources"])
        for row in conn.execute(
            "SELECT dport, COUNT(*) AS n, COALESCE(SUM(bytes), 0) AS bytes, "
            "COUNT(DISTINCT src) AS sources, MIN(id) AS first_seen_row "
            f"FROM events WHERE {where} "
            "GROUP BY dport ORDER BY n DESC, first_seen_row ASC",
            params,
        )
    ]
    apps = collections.Counter(
        {
            row["app"]: row["n"]
            for row in conn.execute(
                "SELECT app, COUNT(*) AS n, MIN(id) AS first_seen_row FROM events "
                f"WHERE {where} GROUP BY app ORDER BY n DESC, first_seen_row ASC",
                params,
            )
        }
    )
    app_bytes = {
        row["app"]: row["bytes"]
        for row in conn.execute(
            "SELECT app, COALESCE(SUM(bytes), 0) AS bytes FROM events "
            f"WHERE {where} GROUP BY app",
            params,
        )
    }
    actions = collections.Counter(
        {
            row["action"]: row["n"]
            for row in conn.execute(
                "SELECT action, COUNT(*) AS n, MIN(id) AS first_seen_row FROM events "
                f"WHERE {where} GROUP BY action ORDER BY n DESC, first_seen_row ASC",
                params,
            )
        }
    )
    ends = collections.Counter(
        {
            row["end_reason"]: row["n"]
            for row in conn.execute(
                "SELECT end_reason, COUNT(*) AS n, MIN(id) AS first_seen_row FROM events "
                f"WHERE {where} GROUP BY end_reason ORDER BY n DESC, first_seen_row ASC",
                params,
            )
        }
    )
    protos = collections.Counter(
        {
            row["proto"]: row["n"]
            for row in conn.execute(
                "SELECT proto, COUNT(*) AS n, MIN(id) AS first_seen_row FROM events "
                f"WHERE {where} GROUP BY proto ORDER BY n DESC, first_seen_row ASC",
                params,
            )
        }
    )
    rules = collections.Counter(
        {
            row["rule"]: row["n"]
            for row in conn.execute(
                "SELECT rule, COUNT(*) AS n, MIN(id) AS first_seen_row FROM events "
                f"WHERE {where} GROUP BY rule ORDER BY n DESC, first_seen_row ASC",
                params,
            )
        }
    )
    dsts = [
        (row["dst"], row["n"], row["bytes"])
        for row in conn.execute(
            "SELECT dst, COUNT(*) AS n, COALESCE(SUM(bytes), 0) AS bytes, "
            "MIN(id) AS first_seen_row "
            f"FROM events WHERE {where} GROUP BY dst "
            "ORDER BY n DESC, first_seen_row ASC",
            params,
        )
    ]

    return {
        "total": int(total["n"]) if total else 0,
        "total_bytes": int(total["b"]) if total else 0,
        "sources": _distinct_count(conn, where, params),
        "first_ts": total["first_ts"] if total else None,
        "last_ts": total["last_ts"] if total else None,
        "minutes": minutes,
        "ports": ports,
        "apps": apps,
        "app_bytes": app_bytes,
        "protos": protos,
        "actions": actions,
        "ends": ends,
        "rules": rules,
        "dsts": dsts,
        "dsts_bytes": sorted(dsts, key=lambda item: item[2], reverse=True),
    }
