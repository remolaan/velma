"""Detection pages: correlation, anomalies, trends and the classifier."""
from __future__ import annotations

import os

from flask import Blueprint, Response, abort, current_app, request

from .context import console

bp = Blueprint("detections", __name__)


@bp.get("/correlation")
def correlation():
    return Response(console().page_correlation(), mimetype="text/html")


@bp.get("/models")
def models():
    return Response(console().page_models(), mimetype="text/html")


@bp.get("/ml")
def ml():
    return Response(console().page_ml(), mimetype="text/html")


@bp.get("/trends")
def trends():
    return Response(console().page_trends(), mimetype="text/html")


@bp.get("/classification")
def classification():
    return Response(
        console().page_classification(request.args.to_dict(flat=False)),
        mimetype="text/html",
    )


@bp.get("/classification.csv")
def classification_csv():
    from ..services import legacy

    payload = console().classification()
    body = legacy.web.classification_csv(payload, request.args.to_dict(flat=False)) \
        if payload else b""
    return Response(
        body,
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=classification.csv"},
    )


@bp.get("/classification-report")
def classification_report():
    path = os.path.join(current_app.config["VELMA_DATA"], "CLASSIFICATION-REPORT.md")
    if not os.path.exists(path):
        abort(404)
    with open(path, encoding="utf-8") as handle:
        return Response(handle.read(), mimetype="text/plain")
