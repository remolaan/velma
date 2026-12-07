"""Session explorer and CSV export."""
from __future__ import annotations

from flask import Blueprint, Response, request

from .context import console

bp = Blueprint("logs", __name__)


@bp.get("/events")
def events():
    return Response(
        console().page_events(request.args.to_dict(flat=False)), mimetype="text/html"
    )


@bp.get("/events.csv")
def events_csv():
    from ..services import legacy

    body = legacy.web.events_csv(
        console().events(), request.args.to_dict(flat=False)
    ).encode("utf-8")
    return Response(
        body,
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=events.csv"},
    )
