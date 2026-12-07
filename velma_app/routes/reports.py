"""Report index, incident report and generated weekly files."""
from __future__ import annotations

import os
import re

from flask import Blueprint, Response, abort, current_app, request

from .context import console

bp = Blueprint("reports", __name__)

WEEKLY = re.compile(r"weekly-report-[\w.-]+\.html")


@bp.get("/reports")
def index():
    data_dir = current_app.config["VELMA_DATA"]
    return Response(console().page_reports(data_dir), mimetype="text/html")


@bp.get("/reports/incident")
def incident():
    from ..services import legacy

    payload = console().correlation()
    if not payload:
        abort(404)
    body = legacy.charts.printable(payload, console().research())
    headers = {"X-Content-Type-Options": "nosniff"}
    if request.args.get("download") == "1":
        headers["Content-Disposition"] = (
            "attachment; filename=velma-incident-report.html"
        )
    return Response(body, mimetype="text/html", headers=headers)


@bp.get("/reports/findings.csv")
def findings_csv():
    from ..services import legacy

    payload = console().correlation()
    if not payload:
        abort(404)
    body = legacy.web.findings_csv(payload)
    return Response(
        body,
        mimetype="text/csv",
        headers={
            "X-Content-Type-Options": "nosniff",
            "Content-Disposition": "attachment; filename=velma-findings.csv",
        },
    )


@bp.get("/reports/<name>")
def weekly(name: str):
    if not WEEKLY.fullmatch(name):
        abort(404)
    path = os.path.join(current_app.config["VELMA_DATA"], name)
    if not os.path.exists(path):
        abort(404)
    with open(path, "rb") as handle:
        body = handle.read()
    return Response(body, mimetype="text/html")
