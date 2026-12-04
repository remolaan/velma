"""Velma Flask application factory."""
from __future__ import annotations

import os

from flask import Flask, render_template

from .auth import init_auth
from .config import Config, load_config
from .routes.health import bp as health_bp
from .routes.pages import bp as pages_bp


def create_app(config: Config | None = None) -> Flask:
    """Create the Flask app.

    ``Config`` can be passed by tests. In production the app is configured from
    environment variables so Gunicorn can use ``velma_app.wsgi:app`` without CLI
    arguments.
    """
    app = Flask(__name__)
    cfg = config or load_config()

    app.config.from_mapping(
        VELMA_DATA=str(cfg.data_dir),
        VELMA_DB=str(cfg.db_path),
        VELMA_LEGACY_URL=cfg.legacy_url or "",
        SECRET_KEY=cfg.secret_key or os.urandom(32),
    )

    init_auth(app, cfg.auth)

    app.register_blueprint(health_bp)
    app.register_blueprint(pages_bp)

    if cfg.legacy_url:
        from .routes.legacy import bp as legacy_bp

        app.register_blueprint(legacy_bp)

    @app.errorhandler(404)
    def not_found(_error):
        return render_template(
            "pages/error.html",
            code=404,
            title="Not found",
            message="That page does not exist yet.",
        ), 404

    @app.errorhandler(500)
    def server_error(_error):
        return render_template(
            "pages/error.html",
            code=500,
            title="Server error",
            message="The request could not be completed.",
        ), 500

    return app
