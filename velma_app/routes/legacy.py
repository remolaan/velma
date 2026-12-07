"""Temporary bridge for pages not migrated to Jinja2 yet.

Set ``VELMA_LEGACY_URL`` (for example ``http://127.0.0.1:8080``) while running
the old console next to the Flask app. Routes with a real Flask endpoint win;
only unmatched paths are proxied.
"""
from __future__ import annotations

import urllib.error
import urllib.request

from flask import Blueprint, Response, current_app, request

bp = Blueprint("legacy", __name__)

FORWARDED_RESPONSE_HEADERS = ("Content-Type", "Content-Disposition", "Cache-Control")


@bp.route("/<path:path>", methods=["GET", "HEAD"])
def proxy(path: str):
    base = (current_app.config.get("VELMA_LEGACY_URL") or "").rstrip("/")
    target = base + request.full_path.rstrip("?")

    headers = {}
    if request.headers.get("Authorization"):
        headers["Authorization"] = request.headers["Authorization"]
    if request.headers.get("Accept"):
        headers["Accept"] = request.headers["Accept"]

    req = urllib.request.Request(target, headers=headers, method=request.method)
    try:
        with urllib.request.urlopen(req, timeout=30) as upstream:
            body = upstream.read()
            response = Response(body, status=upstream.status)
            response_headers = {
                key: upstream.headers[key]
                for key in FORWARDED_RESPONSE_HEADERS
                if upstream.headers.get(key)
            }
    except urllib.error.HTTPError as exc:
        response = Response(exc.read(), status=exc.code)
        response_headers = {
            key: exc.headers[key]
            for key in FORWARDED_RESPONSE_HEADERS
            if exc.headers.get(key)
        }
    except (urllib.error.URLError, TimeoutError):
        return Response(
            "Legacy console unavailable",
            status=502,
            content_type="text/plain; charset=utf-8",
        )

    for key, value in response_headers.items():
        response.headers[key] = value
    return response
