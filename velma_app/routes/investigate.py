"""Investigation, case and story pages."""
from __future__ import annotations

from flask import Blueprint, Response, abort

from .context import console

bp = Blueprint("investigate", __name__)


@bp.get("/investigate")
def index():
    return Response(console().page_investigate_index(), mimetype="text/html")


@bp.get("/investigate/<path:ip>")
def detail(ip: str):
    body = console().page_investigate(ip)
    if body is None:
        abort(404)
    return Response(body, mimetype="text/html")


@bp.get("/behavior")
def behavior():
    return Response(console().page_behavior(), mimetype="text/html")


@bp.get("/case/<path:ip>")
def case(ip: str):
    body = console().page_case(ip)
    if body is None:
        abort(404)
    return Response(body, mimetype="text/html")


@bp.get("/story")
def story_index():
    return Response(console().page_story_index(), mimetype="text/html")


@bp.get("/story/<path:ip>")
def story(ip: str):
    body = console().page_story(ip)
    if body is None:
        abort(404)
    return Response(body, mimetype="text/html")
