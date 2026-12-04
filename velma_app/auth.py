"""HTTP Basic authentication matching the existing Velma console behavior."""
from __future__ import annotations

import hmac

from flask import Response, g, request


PUBLIC_PATHS = ("/healthz",)
PUBLIC_PREFIXES = ("/static/",)


def init_auth(app, credentials: tuple[str, str] | None) -> None:
    """Install the Basic-auth guard when credentials are configured."""
    if not credentials:
        return

    expected_user, expected_password = credentials

    @app.before_request
    def require_basic_auth():
        if request.path in PUBLIC_PATHS or request.path.startswith(PUBLIC_PREFIXES):
            return None

        supplied = request.authorization
        if supplied and supplied.type == "basic":
            user = supplied.username or ""
            password = supplied.password or ""
            if (
                hmac.compare_digest(user, expected_user)
                and hmac.compare_digest(password, expected_password)
            ):
                g.velma_user = user
                return None

        return Response(
            status=401,
            headers={"WWW-Authenticate": 'Basic realm="Velma"'},
            content_type="text/plain; charset=utf-8",
        )
