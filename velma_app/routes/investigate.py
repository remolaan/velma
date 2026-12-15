"""Investigation, case and story pages."""
from __future__ import annotations

import urllib.parse

from flask import Blueprint, Response, abort, redirect, request

from .context import console

bp = Blueprint("investigate", __name__)


@bp.get("/investigate")
def index():
    q = request.args.get("q", "").strip()
    if q:
        c = console()
        known = (
            any(case["src"] == q for case in (c.behavior() or {}).get("cases", []))
            or any(d["src"] == q for d in c.research().get("dossiers", []))
            or q in c.events()
        )
        if known:
            return redirect("/investigate/" + urllib.parse.quote(q), code=302)
    return Response(console().page_investigate_index(q), mimetype="text/html")


@bp.get("/investigate/<path:ip>")
def detail(ip: str):
    body = console().page_investigate(ip, request.args.to_dict(flat=False))
    if body is None:
        abort(404)
    return Response(body, mimetype="text/html")


@bp.get("/behavior")
def behavior():
    return redirect("/investigate", code=301)


@bp.get("/case/<path:ip>")
def case(ip: str):
    return redirect("/investigate/" + urllib.parse.quote(ip), code=301)


@bp.get("/story")
def story_index():
    return redirect("/investigate", code=301)


@bp.get("/story/<path:ip>")
def story(ip: str):
    return redirect("/investigate/" + urllib.parse.quote(ip), code=301)
