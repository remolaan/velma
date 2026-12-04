"""Queries for ML classification predictions and metrics."""
from __future__ import annotations

import sqlite3
from typing import Any

from .common import artifact, json_value, like, page_window, require_run_id, row_to_dict
from .runs import run_meta


PREDICTION_SORTS = {
    "src": "src",
    "risk": "risk",
    "p_attack": "p_attack",
    "predicted": "predicted",
    "actual": "actual",
    "rule_label": "rule_label",
}


def decode_prediction(row: sqlite3.Row | None) -> dict[str, Any] | None:
    prediction = row_to_dict(row)
    if prediction is None:
        return None
    prediction["p_class"] = json_value(prediction.pop("p_class_json", None), {})
    return prediction


def _where(
    run_id: int,
    predicted: str | None = None,
    actual: str | None = None,
    rule_label: str | None = None,
    split: str | None = None,
    q: str | None = None,
    min_p_attack: float | None = None,
) -> tuple[str, list[Any]]:
    clauses = ["run_id = ?"]
    params: list[Any] = [run_id]
    if predicted:
        clauses.append("predicted = ?")
        params.append(predicted)
    if actual:
        clauses.append("actual = ?")
        params.append(actual)
    if rule_label:
        clauses.append("rule_label = ?")
        params.append(rule_label)
    if split:
        clauses.append("split = ?")
        params.append(split)
    if q:
        needle = like(q)
        clauses.append("(src LIKE ? OR country LIKE ? OR rule_label LIKE ?)")
        params.extend([needle, needle, needle])
    if min_p_attack is not None:
        clauses.append("p_attack >= ?")
        params.append(float(min_p_attack))
    return " AND ".join(clauses), params


def count_predictions(
    conn: sqlite3.Connection,
    run_id: int | None = None,
    **filters: Any,
) -> int:
    run_id = require_run_id(conn, run_id)
    where, params = _where(
        run_id,
        predicted=filters.get("predicted"),
        actual=filters.get("actual"),
        rule_label=filters.get("rule_label"),
        split=filters.get("split"),
        q=filters.get("q"),
        min_p_attack=filters.get("min_p_attack"),
    )
    row = conn.execute(
        f"SELECT COUNT(*) AS n FROM predictions WHERE {where}", params
    ).fetchone()
    return int(row["n"]) if row else 0


def list_predictions(
    conn: sqlite3.Connection,
    run_id: int | None = None,
    *,
    predicted: str | None = None,
    actual: str | None = None,
    rule_label: str | None = None,
    split: str | None = None,
    q: str | None = None,
    min_p_attack: float | None = None,
    sort: str = "p_attack",
    desc: bool = True,
    limit: int = 100,
    offset: int = 0,
) -> list[dict[str, Any]]:
    run_id = require_run_id(conn, run_id)
    where, params = _where(
        run_id, predicted, actual, rule_label, split, q, min_p_attack
    )
    order = PREDICTION_SORTS.get(sort, "p_attack")
    direction = "DESC" if desc else "ASC"
    limit, offset = page_window(limit, offset)
    rows = conn.execute(
        f"SELECT * FROM predictions WHERE {where} "
        f"ORDER BY {order} {direction}, src ASC LIMIT ? OFFSET ?",
        [*params, limit, offset],
    ).fetchall()
    return [
        prediction
        for row in rows
        if (prediction := decode_prediction(row)) is not None
    ]


def get_prediction(
    conn: sqlite3.Connection,
    run_id: int | None,
    src: str,
) -> dict[str, Any] | None:
    run_id = require_run_id(conn, run_id)
    row = conn.execute(
        "SELECT * FROM predictions WHERE run_id = ? AND src = ?",
        (run_id, src),
    ).fetchone()
    return decode_prediction(row)


def load_ml_metrics(
    conn: sqlite3.Connection,
    run_id: int | None = None,
) -> dict[str, Any]:
    run_id = require_run_id(conn, run_id)
    payload = artifact(conn, run_id, "ml_metrics", {}) or {}
    return payload if isinstance(payload, dict) else {}


def load_classification(
    conn: sqlite3.Connection,
    run_id: int | None = None,
) -> dict[str, Any] | None:
    """Return the classification shape used by the current pages."""
    run_id = require_run_id(conn, run_id)
    payload = artifact(conn, run_id, "classification", None)
    if isinstance(payload, dict) and payload.get("predictions"):
        return payload

    predictions = list_predictions(conn, run_id, limit=1000)
    metrics = load_ml_metrics(conn, run_id)
    if not predictions and not metrics:
        return None

    result = dict(payload) if isinstance(payload, dict) else {}
    meta = run_meta(conn, run_id)
    meta.update(metrics)
    result["meta"] = {**meta, **(result.get("meta") or {})}
    result["predictions"] = predictions
    result.setdefault("binary", metrics.get("binary_detector", {}))
    result.setdefault("multiclass", metrics.get("multiclass", {}))
    result.setdefault("feature_importance", metrics.get("top_weights", []))
    result.setdefault("class_importance", {})
    return result
