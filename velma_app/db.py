"""Read-only SQLite connections for web requests.

The importer owns writes. Request connections are opened with ``query_only`` so
a page handler cannot accidentally mutate the read model.
"""
from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

from flask import current_app, g


class DatabaseUnavailable(RuntimeError):
    """Raised when the configured SQLite read model cannot be opened."""


def connect(path: str | Path) -> sqlite3.Connection:
    path = str(path)
    if path != ":memory:":
        db_path = Path(path).expanduser()
        if not db_path.exists():
            raise DatabaseUnavailable(f"Database not found: {db_path}")
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5)
    else:
        conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA query_only = ON")
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 5000")
    return conn


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        try:
            g.db = connect(current_app.config["VELMA_DB"])
        except (OSError, sqlite3.Error) as exc:
            raise DatabaseUnavailable(str(exc)) from exc
    return g.db


def close_db(_error: BaseException | None = None) -> None:
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_app(app: Any) -> None:
    app.teardown_appcontext(close_db)
