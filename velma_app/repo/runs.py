"""Queries for analysis runs."""
from __future__ import annotations

import sqlite3
from typing import Any

from .common import artifact, require_run_id, row_to_dict


RUN_COLUMNS = (
    "id, imported_at, source, start, end, sessions, sources_count, bin_sec, "
    "threat_loaded, alerts, linked, unmapped, schema_version, active"
)


def _decode_run(row: sqlite3.Row | None) -> dict[str, Any] | None:
    run = row_to_dict(row)
    if run is None:
        return None
    run["threat_loaded"] = bool(run.get("threat_loaded"))
    run["active"] = bool(run.get("active"))
    return run


def active_run(conn: sqlite3.Connection) -> dict[str, Any] | None:
    row = conn.execute(
        f"SELECT {RUN_COLUMNS} FROM runs WHERE active = 1 LIMIT 1"
    ).fetchone()
    return _decode_run(row)


def get_run(conn: sqlite3.Connection, run_id: int) -> dict[str, Any] | None:
    row = conn.execute(
        f"SELECT {RUN_COLUMNS} FROM runs WHERE id = ?",
        (run_id,),
    ).fetchone()
    return _decode_run(row)


def require_active_run(conn: sqlite3.Connection) -> dict[str, Any]:
    run = active_run(conn)
    if run is None:
        raise LookupError("No active analysis run")
    return run


def list_runs(conn: sqlite3.Connection, limit: int = 20) -> list[dict[str, Any]]:
    rows = conn.execute(
        f"SELECT {RUN_COLUMNS} FROM runs ORDER BY id DESC LIMIT ?",
        (max(1, min(int(limit), 500)),),
    ).fetchall()
    return [run for row in rows if (run := _decode_run(row)) is not None]


def run_meta(conn: sqlite3.Connection, run_id: int | None = None) -> dict[str, Any]:
    """Return the metadata shape used by the current analysis pages."""
    run_id = require_run_id(conn, run_id)
    run = get_run(conn, run_id)
    if run is None:
        raise LookupError(f"Unknown analysis run: {run_id}")

    research_meta = artifact(conn, run_id, "research_meta", {}) or {}
    timeline = research_meta.get("timeline", []) if isinstance(research_meta, dict) else []

    return {
        "run_id": run_id,
        "source": run.get("source"),
        "sessions": run.get("sessions") or 0,
        "sources": run.get("sources_count") or 0,
        "sources_count": run.get("sources_count") or 0,
        "start": run.get("start"),
        "end": run.get("end"),
        "bin_sec": run.get("bin_sec"),
        "threat_loaded": run.get("threat_loaded", False),
        "alerts": run.get("alerts") or 0,
        "linked": run.get("linked") or 0,
        "unmapped": run.get("unmapped") or 0,
        "timeline": timeline,
    }
