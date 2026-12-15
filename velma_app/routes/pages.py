"""Dashboard, statistics and source pages."""
from __future__ import annotations

import urllib.parse

from flask import Blueprint, Response, abort, redirect, render_template, request

from .context import console

bp = Blueprint("pages", __name__)


@bp.get("/")
def dashboard():
    return Response(console().page_home(), mimetype="text/html")


@bp.get("/overview")
def overview():
    return Response(console().page_overview(), mimetype="text/html")


@bp.get("/traffic")
def traffic():
    return redirect("/overview", code=301)


@bp.get("/timeline")
def timeline():
    return redirect("/overview", code=301)


@bp.get("/sources")
def sources():
    return Response(console().page_sources(), mimetype="text/html")


@bp.get("/source/<path:ip>")
def source(ip: str):
    target = "/investigate/" + urllib.parse.quote(ip)
    if request.query_string:
        target += "?" + request.query_string.decode("latin-1")
    return redirect(target, code=301)


@bp.get("/campaigns")
def campaigns():
    return Response(console().page_campaigns(), mimetype="text/html")


@bp.get("/matrix")
def matrix():
    return Response(console().page_matrix(), mimetype="text/html")


def _not_found():
    return render_template(
        "pages/error.html",
        code=404,
        title="Not found",
        message="That page does not exist yet.",
    ), 404
