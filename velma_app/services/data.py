"""Application-level read models assembled from repository queries."""
from __future__ import annotations

import sqlite3
from typing import Any

from .legacy import charts, ui
from ..repo import artifacts, behavior, classification, correlation
from ..repo import events, models, runs, sources, stories


def run_id(conn: sqlite3.Connection, value: int | None = None) -> int:
    return runs.require_run_id(conn, value)


def research(
    conn: sqlite3.Connection,
    run_id_value: int | None = None,
    *,
    limit: int = 10000,
) -> dict[str, Any]:
    run_id_value = run_id(conn, run_id_value)
    return {
        "meta": runs.run_meta(conn, run_id_value),
        "dossiers": sources.list_sources(
            conn, run_id_value, sort="rowid", desc=False,
            limit=limit, max_limit=limit,
        ),
        "campaigns": artifacts.get_artifact(conn, run_id_value, "campaigns", []) or [],
        "coordinated": artifacts.get_artifact(conn, run_id_value, "coordinated", []) or [],
    }


def stats(conn: sqlite3.Connection, run_id_value: int | None = None) -> dict[str, Any]:
    return events.event_stats(conn, run_id_value)


def classification_payload(
    conn: sqlite3.Connection,
    run_id_value: int | None = None,
) -> dict[str, Any] | None:
    return classification.load_classification(conn, run_id_value)


def metrics(
    conn: sqlite3.Connection,
    run_id_value: int | None = None,
) -> dict[str, Any]:
    return classification.load_ml_metrics(conn, run_id_value)


def behavior_payload(
    conn: sqlite3.Connection,
    run_id_value: int | None = None,
) -> dict[str, Any] | None:
    return behavior.load_behavior(conn, run_id_value)


def correlation_payload(
    conn: sqlite3.Connection,
    run_id_value: int | None = None,
) -> dict[str, Any] | None:
    return correlation.load_correlation(conn, run_id_value)


def models_payload(
    conn: sqlite3.Connection,
    run_id_value: int | None = None,
) -> dict[str, Any] | None:
    return models.load_models(conn, run_id_value)


def story_payload(
    conn: sqlite3.Connection,
    run_id_value: int | None = None,
) -> dict[str, Any] | None:
    return stories.load_story(conn, run_id_value)


def source_payload(
    conn: sqlite3.Connection,
    src: str,
    run_id_value: int | None = None,
) -> dict[str, Any] | None:
    run_id_value = run_id(conn, run_id_value)
    source = sources.get_source(conn, run_id_value, src)
    if source is None:
        return None
    return {
        "source": source,
        "events": events.source_events(conn, run_id_value, src, limit=5000),
        "prediction": classification.get_prediction(conn, run_id_value, src),
        "case": behavior.get_behavior_case(conn, run_id_value, src),
        "findings": correlation.findings_for_source(conn, run_id_value, src),
        "story": stories.get_story(conn, run_id_value, src),
    }


def dashboard_cases(
    conn: sqlite3.Connection,
    run_id_value: int | None = None,
    *,
    limit: int = 8,
) -> list[dict[str, Any]]:
    run_id_value = run_id(conn, run_id_value)
    payload = research(conn, run_id_value)
    source_map = {item["src"]: item for item in payload["dossiers"]}
    K = correlation_payload(conn, run_id_value)
    findings = K.get("findings", []) if K else []
    loaded = bool(K and K["meta"].get("threat_loaded"))

    order: list[str] = []
    for finding in sorted(
        findings,
        key=lambda item: (
            {"corroborated": 0, "threat only": 1, "traffic only": 2}.get(
                item["status"], 3
            ),
            -int(item.get("last") or 0),
        ),
    ):
        if finding["src"] not in order:
            order.append(finding["src"])
    order.extend(
        item["src"]
        for item in sorted(
            (entry for entry in payload["dossiers"] if entry["label"] != "background"),
            key=lambda entry: -float(entry.get("risk") or 0),
        )
    )
    order = list(dict.fromkeys(order))[:limit]

    cases = []
    for src in order:
        dossier = source_map.get(src, {})
        mine = [finding for finding in findings if finding["src"] == src]
        categories = {finding["category"] for finding in mine}
        why = (
            mine[0]["status"]
            if mine
            else "rule label: " + str(dossier.get("label") or "none")
        )
        if not mine and dossier.get("label") == "beacon" and dossier.get("inbound"):
            why = "inbound periodic check-ins, no attack stage"
        cases.append(
            {
                "src": src,
                "country": dossier.get("country") or "unknown country",
                "why": why,
                "trail": ui.trail(dossier.get("label"), categories, loaded),
            }
        )
    return cases


def events_payload(
    conn: sqlite3.Connection,
    run_id_value: int | None = None,
) -> dict[str, list[list[Any]]]:
    """Return ``{src: [PAN tuple, ...]}`` in the legacy page renderer shape."""
    run_id_value = run_id(conn, run_id_value)
    rows = conn.execute(
        "SELECT e.src, e.ts, e.dst, e.dport, e.sport, e.proto, e.app, e.action, "
        "e.bytes, e.elapsed, e.end_reason, e.rule "
        "FROM events e JOIN sources s ON s.run_id = e.run_id AND s.src = e.src "
        "WHERE e.run_id = ? ORDER BY s.rowid ASC, e.ts ASC",
        (run_id_value,),
    ).fetchall()
    grouped: dict[str, list[list[Any]]] = {}
    for row in rows:
        grouped.setdefault(row["src"], []).append(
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
        )
    order = artifacts.get_artifact(
        conn, run_id_value, "event_source_order", []
    ) or []
    if order:
        ordered = {src: grouped[src] for src in order if src in grouped}
        ordered.update(
            (src, rows_) for src, rows_ in grouped.items() if src not in ordered
        )
        return ordered
    return grouped


def report_files(
    conn: sqlite3.Connection,
    data_dir: Any,
    run_id_value: int | None = None,
) -> list[str]:
    """Absolute paths for report files recorded in the read model."""
    from pathlib import Path

    from ..repo import reports

    run_id_value = run_id(conn, run_id_value)
    base = Path(data_dir)
    return [
        str(base / item["filename"])
        for item in reports.list_reports(conn, run_id_value, kind="weekly", limit=1000)
        if (base / item["filename"]).exists()
    ]


def report_dashboard(
    conn: sqlite3.Connection,
    run_id_value: int | None = None,
) -> str:
    run_id_value = run_id(conn, run_id_value)
    K = correlation_payload(conn, run_id_value)
    R = research(conn, run_id_value)
    return charts.dashboard(K, R) if K else ""
