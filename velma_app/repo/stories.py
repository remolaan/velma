"""Queries for attack stories and source ranges."""
from __future__ import annotations

import sqlite3
from typing import Any

from .common import artifact, json_value, require_run_id


def decode_story(row: sqlite3.Row | None) -> dict[str, Any] | None:
    if row is None:
        return None
    story = json_value(row["story_json"], {})
    if not isinstance(story, dict):
        story = {}
    story.setdefault("src", row["src"])
    return story


def get_story(
    conn: sqlite3.Connection,
    run_id: int | None,
    src: str,
) -> dict[str, Any] | None:
    run_id = require_run_id(conn, run_id)
    row = conn.execute(
        "SELECT src, story_json FROM stories WHERE run_id = ? AND src = ?",
        (run_id, src),
    ).fetchone()
    return decode_story(row)


def list_stories(
    conn: sqlite3.Connection,
    run_id: int | None = None,
    *,
    limit: int = 1000,
    offset: int = 0,
) -> list[dict[str, Any]]:
    run_id = require_run_id(conn, run_id)
    rows = conn.execute(
        "SELECT src, story_json FROM stories WHERE run_id = ? "
        "ORDER BY rowid ASC LIMIT ? OFFSET ?",
        (run_id, max(1, min(int(limit), 5000)), max(0, int(offset))),
    ).fetchall()
    return [story for row in rows if (story := decode_story(row)) is not None]


def decode_range(row: sqlite3.Row | None) -> dict[str, Any] | None:
    if row is None:
        return None
    item = dict(row)
    item["sources"] = json_value(item.pop("sources_json", None), [])
    item["motives"] = json_value(item.pop("motives_json", None), [])
    return item


def list_story_ranges(
    conn: sqlite3.Connection,
    run_id: int | None = None,
) -> list[dict[str, Any]]:
    run_id = require_run_id(conn, run_id)
    rows = conn.execute(
        "SELECT * FROM story_ranges WHERE run_id = ? ORDER BY id ASC",
        (run_id,),
    ).fetchall()
    return [item for row in rows if (item := decode_range(row)) is not None]


def load_story(
    conn: sqlite3.Connection,
    run_id: int | None = None,
) -> dict[str, Any] | None:
    run_id = require_run_id(conn, run_id)
    stories = list_stories(conn, run_id)
    ranges = list_story_ranges(conn, run_id)
    payload = artifact(conn, run_id, "story", {}) or {}
    if not stories and not ranges and not payload:
        return None

    result = dict(payload) if isinstance(payload, dict) else {}
    result["sources"] = {story["src"]: story for story in stories}
    result["ip_ranges"] = ranges
    result.setdefault("ml_quality", {})
    return result
