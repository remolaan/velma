#!/usr/bin/env python3
"""Import Velma analysis JSON into the SQLite read model.

Usage:
    python3.12 tools/import_analysis.py \
        --analysis analysis --db instance/velma.sqlite3

Only this tool writes to the database. The web app opens it read-only.
"""
from __future__ import annotations

import argparse
import datetime as dt
import glob
import json
import sqlite3
import sys
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = ROOT / "migrations" / "001_initial.sql"
REQUIRED_FILES = ("research.json", "events.json")


def json_dump(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def read_json(path: Path, default: Any = None) -> Any:
    if not path.exists():
        return default
    with path.open(encoding="utf-8") as handle:
        return json.load(handle)


def iso_mtime(path: Path) -> str:
    return dt.datetime.fromtimestamp(
        path.stat().st_mtime, dt.timezone.utc
    ).isoformat()


def validate_analysis(analysis: Path) -> None:
    if not analysis.is_dir():
        raise SystemExit(f"Analysis directory not found: {analysis}")
    missing = [name for name in REQUIRED_FILES if not (analysis / name).exists()]
    if missing:
        raise SystemExit(
            "Missing required analysis file(s): " + ", ".join(missing)
        )


def collect(analysis: Path) -> dict[str, Any]:
    """Load and validate all supported inputs before touching the database."""
    validate_analysis(analysis)
    research = read_json(analysis / "research.json")
    events = read_json(analysis / "events.json")
    if not isinstance(research, dict) or not isinstance(events, dict):
        raise SystemExit("research.json and events.json must contain JSON objects")

    behavior = read_json(analysis / "behavior.json", {}) or {}
    classification = read_json(analysis / "classification.json", {}) or {}
    metrics = read_json(analysis / "ml_metrics.json", {}) or {}
    correlation = read_json(analysis / "correlation.json", {}) or {}
    models = read_json(analysis / "models.json", {}) or {}
    story = read_json(analysis / "story.json", {}) or {}

    for src, rows in events.items():
        if not isinstance(rows, list):
            raise SystemExit(f"events.json entry for {src} must be a list")
        for row in rows:
            if not isinstance(row, list) or len(row) < 11:
                raise SystemExit(f"events.json has an invalid row for {src}")

    return {
        "research": research,
        "events": events,
        "behavior": behavior,
        "classification": classification,
        "metrics": metrics,
        "correlation": correlation,
        "models": models,
        "story": story,
    }


def build_counts(data: dict[str, Any], analysis: Path) -> dict[str, int]:
    research = data["research"]
    correlation = data["correlation"]
    story = data["story"]
    models = data["models"]
    return {
        "sources": len(research.get("dossiers", [])),
        "events": sum(len(rows) for rows in data["events"].values()),
        "behavior_cases": len(data["behavior"].get("cases", [])),
        "predictions": len(data["classification"].get("predictions", [])),
        "findings": len(correlation.get("findings", [])),
        "anomalies": len(models.get("anomalies", [])),
        "stories": len(story.get("sources", {})),
        "story_ranges": len(story.get("ip_ranges", [])),
        "reports": len(report_rows(analysis)),
    }


def report_rows(analysis: Path) -> list[tuple[str, str, str, str, str]]:
    rows: list[tuple[str, str, str, str, str]] = []
    for path in sorted(analysis.glob("weekly-report-*.html"), reverse=True):
        rows.append(
            (
                path.name,
                "weekly",
                path.name,
                iso_mtime(path),
                path.name,
            )
        )
    report = analysis / "CLASSIFICATION-REPORT.md"
    if report.exists():
        rows.append(
            (
                report.name,
                "classification",
                "ML classification report",
                iso_mtime(report),
                report.name,
            )
        )
    return rows


def open_database(db_path: Path, init_only: bool = False) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA synchronous = NORMAL")
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 5000")
    conn.executescript(SCHEMA_PATH.read_text(encoding="utf-8"))

    row = conn.execute("SELECT MAX(schema_version) AS v FROM runs").fetchone()
    current = int(row["v"]) if row and row["v"] is not None else 0
    if current > SCHEMA_VERSION:
        raise SystemExit(
            f"Database schema {current} is newer than importer {SCHEMA_VERSION}"
        )
    if init_only:
        conn.commit()
    return conn


def import_run(
    conn: sqlite3.Connection,
    analysis: Path,
    data: dict[str, Any],
    *,
    prune: int = 0,
) -> tuple[int, dict[str, int]]:
    research = data["research"]
    events = data["events"]
    behavior = data["behavior"]
    classification = data["classification"]
    metrics = data["metrics"]
    correlation = data["correlation"]
    models = data["models"]
    story = data["story"]
    expected = build_counts(data, analysis)

    meta = research.get("meta", {}) or {}
    corr_meta = correlation.get("meta", {}) or {}
    imported_at = dt.datetime.now(dt.timezone.utc).isoformat()

    conn.execute("BEGIN IMMEDIATE")
    try:
        conn.execute("UPDATE runs SET active = 0 WHERE active = 1")
        cur = conn.execute(
            "INSERT INTO runs (imported_at, source, start, end, sessions, "
            "sources_count, bin_sec, threat_loaded, alerts, linked, unmapped, "
            "schema_version, active) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,1)",
            (
                imported_at,
                meta.get("source"),
                meta.get("start"),
                meta.get("end"),
                meta.get("sessions"),
                len(research.get("dossiers", [])),
                meta.get("bin_sec"),
                1 if corr_meta.get("threat_loaded") else 0,
                corr_meta.get("alerts", 0),
                corr_meta.get("linked", 0),
                corr_meta.get("unmapped", 0),
                SCHEMA_VERSION,
            ),
        )
        run_id = int(cur.lastrowid)

        for dossier in research.get("dossiers", []):
            conn.execute(
                "INSERT INTO sources (run_id, src, country, first_seen, last_seen, "
                "duration_min, sessions, inbound, bytes, packets, uniq_dports, "
                "uniq_dst, port_entropy, top_port, top_port_service, "
                "top_port_sessions, label, risk, flags_json, top_ports_json, "
                "top_apps_json, top_dst_json, end_reasons_json, actions_json, "
                "protos_json, beacons_json, chain_json, series_json, dossier_json) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    run_id,
                    dossier.get("src"),
                    dossier.get("country"),
                    dossier.get("first_seen"),
                    dossier.get("last_seen"),
                    dossier.get("duration_min"),
                    dossier.get("sessions"),
                    dossier.get("inbound"),
                    dossier.get("bytes"),
                    dossier.get("packets"),
                    dossier.get("uniq_dports"),
                    dossier.get("uniq_dst"),
                    dossier.get("port_entropy"),
                    dossier.get("top_port"),
                    dossier.get("top_port_service"),
                    dossier.get("top_port_sessions"),
                    dossier.get("label"),
                    dossier.get("risk"),
                    json_dump(dossier.get("flags", [])),
                    json_dump(dossier.get("top_ports", [])),
                    json_dump(dossier.get("top_apps", [])),
                    json_dump(dossier.get("top_dst", [])),
                    json_dump(dossier.get("end_reasons", {})),
                    json_dump(dossier.get("actions", {})),
                    json_dump(dossier.get("protos", {})),
                    json_dump(dossier.get("beacons", [])),
                    json_dump(dossier.get("chain", [])),
                    json_dump(dossier.get("series", [])),
                    json_dump(dossier),
                ),
            )

        for src, rows in events.items():
            conn.executemany(
                "INSERT INTO events (run_id, src, ts, dst, dport, sport, proto, "
                "app, action, bytes, elapsed, end_reason, rule) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                [
                    (
                        run_id,
                        src,
                        int(row[0]),
                        str(row[1]),
                        str(row[2]),
                        str(row[3]),
                        str(row[4]),
                        str(row[5]),
                        str(row[6]),
                        int(row[7]),
                        int(row[8]),
                        str(row[9]),
                        str(row[10]),
                    )
                    for row in rows
                ],
            )

        for case in behavior.get("cases", []):
            conn.execute(
                "INSERT INTO behavior_cases (run_id, src, risk, sessions, bytes, "
                "first, last, span_s, verdict, confidence, automation_score, "
                "evidence_json, features_json, chain_json, case_json) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    run_id,
                    case.get("src"),
                    case.get("risk"),
                    case.get("sessions"),
                    case.get("bytes"),
                    case.get("first"),
                    case.get("last"),
                    case.get("span_s"),
                    case.get("verdict"),
                    case.get("confidence"),
                    case.get("automation_score"),
                    json_dump(case.get("evidence", [])),
                    json_dump(case.get("features", {})),
                    json_dump(case.get("chain", [])),
                    json_dump(case),
                ),
            )

        for prediction in classification.get("predictions", []):
            conn.execute(
                "INSERT INTO predictions (run_id, src, country, first_seen, "
                "rule_label, rule_verdict, risk, target, actual, split, predicted, "
                "p_attack, p_class_json) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    run_id,
                    prediction.get("src"),
                    prediction.get("country"),
                    prediction.get("first_seen"),
                    prediction.get("rule_label"),
                    prediction.get("rule_verdict"),
                    prediction.get("risk"),
                    prediction.get("target"),
                    prediction.get("actual"),
                    prediction.get("split"),
                    prediction.get("predicted"),
                    prediction.get("p_attack"),
                    json_dump(prediction.get("p_class", {})),
                ),
            )

        for finding in correlation.get("findings", []):
            conn.execute(
                "INSERT INTO correlation_findings (run_id, category, src, "
                "first_ts, last_ts, severity, alerts, linked, acc, status, "
                "traffic_json, threat_json) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    run_id,
                    finding.get("category"),
                    finding.get("src"),
                    int(finding.get("first", 0)),
                    int(finding.get("last", 0)),
                    finding.get("severity"),
                    finding.get("alerts", 0),
                    finding.get("linked", 0),
                    finding.get("acc"),
                    finding.get("status", "traffic only"),
                    json_dump(finding.get("traffic", [])),
                    json_dump(finding.get("threat", [])),
                ),
            )

        for anomaly in models.get("anomalies", []):
            conn.execute(
                "INSERT INTO anomalies (run_id, src, score, rule_label, "
                "unusual_json) VALUES (?,?,?,?,?)",
                (
                    run_id,
                    anomaly.get("src"),
                    anomaly.get("score"),
                    anomaly.get("rule_label"),
                    json_dump(anomaly.get("unusual", [])),
                ),
            )

        for src, value in story.get("sources", {}).items():
            conn.execute(
                "INSERT INTO stories (run_id, src, story_json) VALUES (?,?,?)",
                (run_id, src, json_dump(value)),
            )

        for item in story.get("ip_ranges", []):
            conn.execute(
                "INSERT INTO story_ranges (run_id, network, sessions, sources_json, "
                "motives_json) VALUES (?,?,?,?,?)",
                (
                    run_id,
                    item.get("network"),
                    item.get("sessions"),
                    json_dump(item.get("sources", [])),
                    json_dump(item.get("motives", [])),
                ),
            )

        artifacts = {
            "research_meta": meta,
            "behavior_meta": behavior.get("meta", {}),
            "campaigns": research.get("campaigns", []),
            "coordinated": research.get("coordinated", []),
            "event_source_order": list(events.keys()),
            "ml_metrics": metrics,
            "models": models,
            "story": story,
            "classification": classification,
            "correlation": correlation,
        }
        for name, value in artifacts.items():
            if value:
                conn.execute(
                    "INSERT INTO artifacts (run_id, name, json) VALUES (?,?,?)",
                    (run_id, name, json_dump(value)),
                )

        for filename, kind, title, generated_at, path in report_rows(analysis):
            conn.execute(
                "INSERT INTO reports (run_id, filename, kind, title, generated_at, "
                "path) VALUES (?,?,?,?,?,?)",
                (run_id, filename, kind, title, generated_at, path),
            )

        for label, expected_count in expected.items():
            table = "correlation_findings" if label == "findings" else label
            row = conn.execute(
                f"SELECT COUNT(*) AS n FROM {table} WHERE run_id = ?", (run_id,)
            ).fetchone()
            actual = int(row["n"]) if row else 0
            if actual != expected_count:
                raise RuntimeError(
                    f"row count mismatch for {table}: expected {expected_count}, got {actual}"
                )

        if prune > 0:
            conn.execute(
                "DELETE FROM runs WHERE id NOT IN "
                "(SELECT id FROM runs ORDER BY id DESC LIMIT ?)",
                (prune,),
            )

        conn.commit()
    except Exception:
        conn.rollback()
        raise

    return run_id, expected


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--analysis", type=Path, default=Path("analysis"))
    parser.add_argument("--db", type=Path, default=Path("instance/velma.sqlite3"))
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--init-only", action="store_true")
    parser.add_argument(
        "--prune",
        type=int,
        default=0,
        metavar="N",
        help="keep only the N most recent runs after import (0 keeps all)",
    )
    args = parser.parse_args()

    analysis = args.analysis.expanduser().resolve()
    db_path = args.db.expanduser().resolve()

    if args.init_only:
        open_database(db_path, init_only=True).close()
        print(f"Schema ready: {db_path}")
        return 0

    data = collect(analysis)
    counts = build_counts(data, analysis)
    if args.dry_run:
        print(json.dumps({"analysis": str(analysis), "counts": counts}, indent=2))
        return 0

    conn = open_database(db_path)
    try:
        run_id, counts = import_run(conn, analysis, data, prune=args.prune)
    finally:
        conn.close()

    print(f"Imported run {run_id} into {db_path}")
    for name, count in counts.items():
        print(f"  {name:16} {count:,}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
