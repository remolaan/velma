"""WSGI entrypoint for Gunicorn.

    gunicorn --workers 2 --threads 4 velma_app.wsgi:app
"""
from __future__ import annotations

from . import create_app

app = create_app()
