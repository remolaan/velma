"""Tests for the B1 Flask foundation."""
from __future__ import annotations

import base64
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from velma_app import create_app
from velma_app.config import Config, load_config


class FoundationAppTests(unittest.TestCase):
    def make_app(self, auth=None):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        return create_app(
            Config(
                data_dir=Path(tmp.name) / "analysis",
                db_path=Path(tmp.name) / "velma.sqlite3",
                auth=auth,
                secret_key="test-secret",
            )
        )

    def test_healthz_is_public(self):
        app = self.make_app()
        response = app.test_client().get("/healthz")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json(), {"ok": True})

    def test_foundation_page_renders(self):
        app = self.make_app()
        response = app.test_client().get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Flask foundation ready", response.data)
        self.assertIn(b"css/velma.css", response.data)

    def test_static_assets_are_public(self):
        app = self.make_app(auth=("admin", "secret"))
        response = app.test_client().get("/static/css/velma.css")
        self.addCleanup(response.close)
        self.assertEqual(response.status_code, 200)

    def test_auth_blocks_pages_and_allows_health(self):
        app = self.make_app(auth=("admin", "secret"))
        client = app.test_client()

        denied = client.get("/")
        self.assertEqual(denied.status_code, 401)
        self.assertEqual(denied.headers["WWW-Authenticate"], 'Basic realm="Velma"')

        self.assertEqual(client.get("/healthz").status_code, 200)

        token = base64.b64encode(b"admin:secret").decode()
        allowed = client.get("/", headers={"Authorization": f"Basic {token}"})
        self.assertEqual(allowed.status_code, 200)

    def test_wrong_password_is_rejected(self):
        app = self.make_app(auth=("admin", "secret"))
        token = base64.b64encode(b"admin:wrong").decode()
        response = app.test_client().get(
            "/", headers={"Authorization": f"Basic {token}"}
        )
        self.assertEqual(response.status_code, 401)

    def test_unknown_route_uses_error_template(self):
        app = self.make_app()
        response = app.test_client().get("/does-not-exist")
        self.assertEqual(response.status_code, 404)
        self.assertIn(b"Not found", response.data)

    def test_config_rejects_invalid_auth(self):
        with mock.patch.dict(os.environ, {"VELMA_AUTH": "missing-colon"}):
            with self.assertRaises(ValueError):
                load_config()

    def test_config_reads_credentials(self):
        with mock.patch.dict(
            os.environ,
            {
                "VELMA_AUTH": "user:pass:with:colons",
                "VELMA_DATA": "/tmp/data",
                "VELMA_DB": "/tmp/velma.sqlite3",
            },
        ):
            config = load_config()
        self.assertEqual(config.auth, ("user", "pass:with:colons"))
        self.assertEqual(str(config.data_dir), "/tmp/data")
        self.assertEqual(str(config.db_path), "/tmp/velma.sqlite3")


if __name__ == "__main__":
    unittest.main()
