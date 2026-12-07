"""Shared per-request console accessor."""
from __future__ import annotations

from flask import g

from .. import db
from ..services.console import Console


def console() -> Console:
    if "console" not in g:
        g.console = Console(db.get_db())
    return g.console
