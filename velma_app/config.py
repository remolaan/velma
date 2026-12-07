"""Environment-backed configuration for the Flask app."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Config:
    data_dir: Path
    db_path: Path
    auth: tuple[str, str] | None = None
    secret_key: str | None = None
    legacy_url: str | None = None


def _parse_auth(raw: str) -> tuple[str, str] | None:
    raw = (raw or "").strip()
    if not raw:
        return None
    if ":" not in raw:
        raise ValueError("VELMA_AUTH must be user:password")
    user, password = raw.split(":", 1)
    if not user:
        raise ValueError("VELMA_AUTH must contain a non-empty username")
    return user, password


def load_config() -> Config:
    """Read configuration from the environment.

    ``CSOC_AUTH`` is accepted as a compatibility fallback for the current
    production service. New deployments should use ``VELMA_AUTH``.
    """
    data_dir = Path(os.environ.get("VELMA_DATA", "analysis")).expanduser().resolve()
    db_path = Path(
        os.environ.get("VELMA_DB", "instance/velma.sqlite3")
    ).expanduser().resolve()

    raw_auth = os.environ.get("VELMA_AUTH") or os.environ.get("CSOC_AUTH", "")
    legacy_url = os.environ.get("VELMA_LEGACY_URL", "").strip() or None

    return Config(
        data_dir=data_dir,
        db_path=db_path,
        auth=_parse_auth(raw_auth),
        secret_key=os.environ.get("VELMA_SECRET_KEY"),
        legacy_url=legacy_url,
    )
