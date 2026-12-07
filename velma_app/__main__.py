"""Development entrypoint.

    python3.12 -m velma_app

Production uses Gunicorn and ``velma_app.wsgi:app``.
"""
from __future__ import annotations

import os

from . import create_app

if __name__ == "__main__":
    app = create_app()
    app.run(
        host=os.environ.get("VELMA_HOST", "127.0.0.1"),
        port=int(os.environ.get("VELMA_PORT", "8081")),
        debug=os.environ.get("VELMA_DEBUG") == "1",
    )
