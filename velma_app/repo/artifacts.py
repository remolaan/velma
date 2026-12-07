"""Direct access to secondary JSON artifacts."""
from __future__ import annotations

import sqlite3
from typing import Any

from .common import artifact, require_run_id


def get_artifact(
    conn: sqlite3.Connection,
    run_id: int | None,
    name: str,
    default: Any = None,
) -> Any:
    run_id = require_run_id(conn, run_id)
    return artifact(conn, run_id, name, default)


def list_artifacts(
    conn: sqlite3.Connection,
    run_id: int | None = None,
) -> list[str]:
    run_id = require_run_id(conn, run_id)
    return [
        row["name"]
        for row in conn.execute(
            "SELECT name FROM artifacts WHERE run_id = ? ORDER BY name",
            (run_id,),
        )
    ]
