"""Route smoke tests for the SQLite-backed Flask console."""
from __future__ import annotations

import base64
import json
import sys
import tempfile
import unittest
from pathlib import Path

from velma_app import create_app
from velma_app.config import Config

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import import_analysis  # noqa: E402

DEMO = ROOT / "demo" / "analysis"

PAGES = [
    "/",
    "/overview",
    "/sources",
    "/campaigns",
    "/matrix",
    "/investigate",
    "/investigate/203.0.113.45",
    "/correlation",
    "/models",
    "/trends",
    "/reports",
    "/classification",
    "/events",
]

REDIRECTS = [
    ("/traffic", "/overview"),
    ("/timeline", "/overview"),
    ("/behavior", "/investigate"),
    ("/story", "/investigate"),
    ("/story/203.0.113.45", "/investigate/203.0.113.45"),
    ("/source/203.0.113.45", "/investigate/203.0.113.45"),
    ("/case/203.0.113.45", "/investigate/203.0.113.45"),
    ("/ml", "/models"),
]

EXPORTS = [
    "/events.csv",
    "/classification.csv",
    "/classification-report",
    "/reports/findings.csv",
    "/reports/incident",
    "/reports/weekly-report-20261113-20261113.html",
]

APIS = [
    "/api/summary",
    "/api/sources",
    "/api/source/203.0.113.45",
    "/api/search?q=beacon",
    "/api/grafana/sources",
    "/api/grafana/meta",
    "/api/grafana/timeline",
    "/api/grafana/top-sources",
    "/api/grafana/classes",
    "/api/grafana/risk",
    "/api/grafana/ports",
    "/api/grafana/campaigns",
    "/api/grafana/source?src=203.0.113.45",
    "/api/grafana/source-ports?src=203.0.113.45",
    "/api/grafana/source-apps?src=203.0.113.45",
    "/api/grafana/source-end?src=203.0.113.45",
    "/api/grafana/source-chain?src=203.0.113.45",
    "/api/grafana/source-beacons?src=203.0.113.45",
    "/api/grafana/events?src=203.0.113.45&limit=5",
    "/api/grafana/series?src=203.0.113.45",
]


class ConsoleRouteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        db_path = Path(cls.tmp.name) / "velma.sqlite3"
        data = import_analysis.collect(DEMO)
        conn = import_analysis.open_database(db_path)
        try:
            import_analysis.import_run(conn, DEMO, data)
        finally:
            conn.close()
        cls.app = create_app(
            Config(
                data_dir=DEMO,
                db_path=db_path,
                secret_key="test-secret",
            )
        )
        cls.client = cls.app.test_client()

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_all_pages_render_from_sqlite(self):
        for path in PAGES:
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.status_code, 200, path)
                self.assertTrue(response.data, path)

    def test_investigation_detail_is_restored(self):
        index = self.client.get("/investigate").get_data(as_text=True)
        self.assertIn("Find a source", index)
        self.assertIn("casehints", index)
        self.assertIn("Search cases", index)

        path = self.client.get("/investigate/203.0.113.45").get_data(as_text=True)
        self.assertIn("hunt-stage", path)
        self.assertIn("story-data", path)
        self.assertIn("SELECT A NODE", path)
        self.assertIn("ANALYST TRIAGE", path)
        self.assertIn("class='radar'", path)
        # The single consolidated view carries the case details and raw sessions.
        self.assertIn("Fingerprint", path)
        self.assertIn("Full session log", path)
        self.assertIn("srcnav", path)
        self.assertIn("Evidence &amp; sessions", path)
        self.assertIn("id='copyip'", path)
        self.assertIn("casenext", path)

    def test_global_search_palette_and_typeahead(self):
        page = self.client.get("/").get_data(as_text=True)
        self.assertIn("id='cmd'", page)
        self.assertIn("data-cmdk", page)
        self.assertIn("Search IP, country, verdict", page)

        found = self.client.get("/api/search?q=203.0.113.45").get_json()
        self.assertTrue(found)
        self.assertEqual(found[0]["src"], "203.0.113.45")
        self.assertEqual(found[0]["kind"], "case")

        text = self.client.get("/api/search?q=beacon").get_json()
        self.assertTrue(text)
        self.assertTrue(all("beacon" in (r["verdict"] + r["label"] + r["src"]).lower()
                            for r in text))

        cases = self.client.get("/investigate").get_data(as_text=True)
        self.assertIn("window.__CASE_INDEX__", cases)

    def test_old_source_views_redirect_to_the_case(self):
        for old, new in REDIRECTS:
            with self.subTest(old=old):
                response = self.client.get(old)
                self.assertIn(response.status_code, (301, 308), old)
                self.assertEqual(response.headers["Location"], new, old)

    def test_exports(self):
        for path in EXPORTS:
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.status_code, 200, path)
                self.assertTrue(response.data, path)
        csv = self.client.get("/events.csv")
        self.assertIn("attachment", csv.headers["Content-Disposition"])
        self.assertEqual(csv.mimetype, "text/csv")

    def test_apis(self):
        for path in APIS:
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.status_code, 200, path)
                self.assertIsNotNone(response.get_json(), path)

    def test_dashboard_uses_sqlite_payload(self):
        response = self.client.get("/")
        self.assertIn(b"Top sources to review", response.data)
        self.assertIn(b"203.0.113.45", response.data)

    def test_sources_page_is_complete_and_explained(self):
        response = self.client.get("/sources")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Where this data comes from", response.data)
        self.assertIn(b"Hide routine sources", response.data)
        self.assertIn(b"Export filtered CSV", response.data)
        # The page embeds every source, not just the first page of the table.
        marker = b"window.__SRC_DATA__="
        start = response.data.index(marker) + len(marker)
        end = response.data.index(b";window.__SRC_INFO__", start)
        rows = json.loads(response.data[start:end])
        self.assertEqual(len(rows), 30)
        self.assertEqual(rows[0]["src"], "203.0.113.45")

    def test_cases_page_is_search_first(self):
        response = self.client.get("/investigate")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Find a source", response.data)
        self.assertIn(b"Search cases", response.data)
        self.assertIn(b"casehints", response.data)
        # The full ranked list lives in Sources; the case finder stays lean.
        self.assertNotIn(b"class='caserow'", response.data)

        # An exact IP search jumps straight to the consolidated case view.
        found = self.client.get("/investigate?q=203.0.113.45")
        self.assertEqual(found.status_code, 302)
        self.assertTrue(found.headers["Location"].endswith("/investigate/203.0.113.45"))

        # Text searches stay on the search page and filter the list.
        text = self.client.get("/investigate?q=beacon").get_data(as_text=True)
        self.assertIn("matches for", text)
        self.assertIn("scheduled beacon", text)

    def test_dark_ui_and_inference_wording(self):
        response = self.client.get("/correlation")
        self.assertIn(b"--bg:#11151d", response.data)
        self.assertIn(b"TRAFFIC and THREAT evidence", response.data)

    def test_auth(self):
        app = create_app(
            Config(
                data_dir=DEMO,
                db_path=Path(self.tmp.name) / "velma.sqlite3",
                auth=("admin", "secret"),
                secret_key="test-secret",
            )
        )
        client = app.test_client()
        self.assertEqual(client.get("/").status_code, 401)
        self.assertEqual(client.get("/healthz").status_code, 200)
        token = base64.b64encode(b"admin:secret").decode()
        allowed = client.get("/", headers={"Authorization": f"Basic {token}"})
        self.assertEqual(allowed.status_code, 200)

    def test_missing_database_is_reported(self):
        app = create_app(
            Config(
                data_dir=DEMO,
                db_path=Path(self.tmp.name) / "absent.sqlite3",
                secret_key="test-secret",
            )
        )
        response = app.test_client().get("/")
        self.assertEqual(response.status_code, 503)
        self.assertIn(b"Database unavailable", response.data)


if __name__ == "__main__":
    unittest.main()
