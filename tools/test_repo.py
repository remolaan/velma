"""Tests for the B3 repository layer."""
from __future__ import annotations

import json
import sqlite3
import unittest
from pathlib import Path

from velma_app.repo import artifacts, behavior, classification, correlation
from velma_app.repo import events, models, reports, runs, sources, stories


SCHEMA_PATH = Path(__file__).resolve().parents[1] / "migrations" / "001_initial.sql"
SCHEMA = """
CREATE TABLE runs (
  id INTEGER PRIMARY KEY,
  imported_at TEXT NOT NULL,
  source TEXT,
  start TEXT,
  end TEXT,
  sessions INTEGER,
  sources_count INTEGER,
  bin_sec INTEGER,
  threat_loaded INTEGER NOT NULL DEFAULT 0,
  alerts INTEGER NOT NULL DEFAULT 0,
  linked INTEGER NOT NULL DEFAULT 0,
  unmapped INTEGER NOT NULL DEFAULT 0,
  schema_version INTEGER NOT NULL,
  active INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE sources (
  run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  src TEXT NOT NULL,
  country TEXT,
  first_seen TEXT,
  last_seen TEXT,
  duration_min REAL,
  sessions INTEGER,
  inbound INTEGER,
  bytes INTEGER,
  packets INTEGER,
  uniq_dports INTEGER,
  uniq_dst INTEGER,
  port_entropy REAL,
  top_port TEXT,
  top_port_service TEXT,
  top_port_sessions INTEGER,
  label TEXT,
  risk REAL,
  flags_json TEXT NOT NULL,
  top_ports_json TEXT NOT NULL,
  top_apps_json TEXT NOT NULL,
  top_dst_json TEXT NOT NULL,
  end_reasons_json TEXT NOT NULL,
  actions_json TEXT NOT NULL,
  protos_json TEXT NOT NULL,
  beacons_json TEXT NOT NULL,
  chain_json TEXT NOT NULL,
  series_json TEXT NOT NULL,
  dossier_json TEXT NOT NULL,
  PRIMARY KEY (run_id, src)
);
CREATE TABLE events (
  id INTEGER PRIMARY KEY,
  run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  src TEXT NOT NULL,
  ts INTEGER NOT NULL,
  dst TEXT NOT NULL,
  dport TEXT NOT NULL,
  sport TEXT NOT NULL,
  proto TEXT NOT NULL,
  app TEXT NOT NULL,
  action TEXT NOT NULL,
  bytes INTEGER NOT NULL,
  elapsed INTEGER NOT NULL,
  end_reason TEXT NOT NULL,
  rule TEXT NOT NULL
);
CREATE TABLE behavior_cases (
  run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  src TEXT NOT NULL,
  risk REAL,
  sessions INTEGER,
  bytes INTEGER,
  first TEXT,
  last TEXT,
  span_s INTEGER,
  verdict TEXT,
  confidence TEXT,
  automation_score REAL,
  evidence_json TEXT NOT NULL,
  features_json TEXT NOT NULL,
  chain_json TEXT NOT NULL,
  case_json TEXT NOT NULL,
  PRIMARY KEY (run_id, src)
);
CREATE TABLE predictions (
  run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  src TEXT NOT NULL,
  country TEXT,
  first_seen TEXT,
  rule_label TEXT,
  rule_verdict TEXT,
  risk REAL,
  target TEXT,
  actual TEXT,
  split TEXT,
  predicted TEXT,
  p_attack REAL,
  p_class_json TEXT NOT NULL,
  PRIMARY KEY (run_id, src)
);
CREATE TABLE correlation_findings (
  id INTEGER PRIMARY KEY,
  run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  category TEXT NOT NULL,
  src TEXT NOT NULL,
  first_ts INTEGER NOT NULL,
  last_ts INTEGER NOT NULL,
  severity TEXT,
  alerts INTEGER,
  linked INTEGER,
  acc TEXT,
  status TEXT NOT NULL,
  traffic_json TEXT NOT NULL,
  threat_json TEXT NOT NULL
);
CREATE TABLE anomalies (
  run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  src TEXT NOT NULL,
  score REAL,
  rule_label TEXT,
  unusual_json TEXT NOT NULL,
  PRIMARY KEY (run_id, src)
);
CREATE TABLE stories (
  run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  src TEXT NOT NULL,
  story_json TEXT NOT NULL,
  PRIMARY KEY (run_id, src)
);
CREATE TABLE story_ranges (
  id INTEGER PRIMARY KEY,
  run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  network TEXT NOT NULL,
  sessions INTEGER,
  sources_json TEXT NOT NULL,
  motives_json TEXT NOT NULL
);
CREATE TABLE artifacts (
  run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  json TEXT NOT NULL,
  PRIMARY KEY (run_id, name)
);
CREATE TABLE reports (
  run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  filename TEXT NOT NULL,
  kind TEXT NOT NULL,
  title TEXT,
  generated_at TEXT,
  path TEXT,
  PRIMARY KEY (run_id, filename)
);
CREATE INDEX events_run_src_ts ON events(run_id, src, ts);
CREATE INDEX events_run_ts ON events(run_id, ts);
CREATE INDEX events_run_dst ON events(run_id, dst);
CREATE INDEX events_run_dport ON events(run_id, dport);
CREATE INDEX corr_run_category ON correlation_findings(run_id, category);
CREATE INDEX corr_run_status ON correlation_findings(run_id, status);
CREATE INDEX corr_run_src ON correlation_findings(run_id, src);
"""


def dumps(value):
    return json.dumps(value, separators=(",", ":"))


class RepositoryTests(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        schema = SCHEMA_PATH.read_text() if SCHEMA_PATH.exists() else SCHEMA
        self.conn.executescript(schema)
        self._seed()

    def tearDown(self):
        self.conn.close()

    def _seed(self):
        c = self.conn
        c.execute(
            "INSERT INTO runs (id, imported_at, source, start, end, sessions, "
            "sources_count, bin_sec, threat_loaded, alerts, linked, unmapped, "
            "schema_version, active) VALUES "
            "(1, '2026-12-04T00:00:00Z', 'demo.csv', '2026-11-13 14:00:00', "
            "'2026-11-13 16:08:10', 3, 1, 300, 1, 10, 9, 1, 1, 1)"
        )
        flags = ["fast_scan", "wide_sweep"]
        top_ports = [["22", 2], ["80", 1]]
        c.execute(
            "INSERT INTO sources (run_id, src, country, first_seen, last_seen, "
            "duration_min, sessions, inbound, bytes, packets, uniq_dports, uniq_dst, "
            "port_entropy, top_port, top_port_service, top_port_sessions, label, risk, "
            "flags_json, top_ports_json, top_apps_json, top_dst_json, end_reasons_json, "
            "actions_json, protos_json, beacons_json, chain_json, series_json, "
            "dossier_json) VALUES "
            "(1, '203.0.113.45', 'Bulgaria', '2026-11-13 14:00:00', "
            "'2026-11-13 14:19:57', 19.9, 3, 3, 1000, 6, 3, 1, 8.3, "
            "'22', 'ssh', 2, 'port_scan', 52.0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                dumps(flags),
                dumps(top_ports),
                dumps([["198.51.100.10", 3]]),
                dumps([["198.51.100.10", 3]]),
                dumps({"tcp-rst-from-client": 3}),
                dumps({"allow": 3}),
                dumps({"tcp": 3}),
                dumps([]),
                dumps([{"stage": "recon", "first": "2026-11-13 14:00:00", "n": 3}]),
                dumps([[0, 1], [1, 2]]),
                dumps({"src": "203.0.113.45", "label": "port_scan"}),
            ),
        )
        event_rows = [
            (1, 1, "203.0.113.45", 100, "198.51.100.10", "22", "40000", "tcp",
             "ssh", "allow", 200, 1, "tcp-rst-from-client", "SERVER_SSH"),
            (2, 1, "203.0.113.45", 110, "198.51.100.10", "80", "40001", "tcp",
             "http", "allow", 300, 2, "tcp-fin", "SERVER_WEB_IN"),
            (3, 1, "203.0.113.45", 119, "198.51.100.11", "443", "40002", "tcp",
             "ssl", "deny", 400, 3, "tcp-rst-from-server", "SERVER_WEB_IN"),
        ]
        c.executemany(
            "INSERT INTO events (id, run_id, src, ts, dst, dport, sport, proto, "
            "app, action, bytes, elapsed, end_reason, rule) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            event_rows,
        )
        c.execute(
            "INSERT INTO correlation_findings (id, run_id, category, src, first_ts, "
            "last_ts, severity, alerts, linked, acc, status, traffic_json, threat_json) "
            "VALUES "
            "(1, 1, 'recon', '203.0.113.45', 100, 300, 'medium', 3, 3, "
            "'#1 talker', 'corroborated', ?, ?)",
            (
                dumps(["20 distinct host:port targets in 60 s"]),
                dumps(["scan: DEMO TCP Port Scan (medium)"]),
            ),
        )
        c.execute(
            "INSERT INTO correlation_findings (id, run_id, category, src, first_ts, "
            "last_ts, severity, alerts, linked, acc, status, traffic_json, threat_json) "
            "VALUES "
            "(2, 1, 'blended', '203.0.113.45', 100, 300, 'high', 1, 1, "
            "'none', 'threat only', ?, ?)",
            (dumps(["beacon-like timing"]), dumps(["C2 callback"])),
        )
        c.execute(
            "INSERT INTO behavior_cases (run_id, src, risk, sessions, bytes, first, "
            "last, span_s, verdict, confidence, automation_score, evidence_json, "
            "features_json, chain_json, case_json) VALUES "
            "(1, '203.0.113.45', 52.0, 3, 1000, '14:00:00', '14:19:57', 1197, "
            "'incomplete protocol crawler', 'high', 75, ?, ?, ?, ?)",
            (
                dumps(["334 distinct ports"]),
                dumps({"sessions": 3}),
                dumps([{"stage": "recon", "n": 3}]),
                dumps({"src": "203.0.113.45", "label": "port_scan"}),
            ),
        )
        c.execute(
            "INSERT INTO predictions (run_id, src, country, first_seen, rule_label, "
            "rule_verdict, risk, target, actual, split, predicted, p_attack, "
            "p_class_json) VALUES "
            "(1, '203.0.113.45', 'Bulgaria', '2026-11-13 14:00:00', "
            "'port_scan', 'crawler', 52.0, 'scan_or_enum', 'scan_or_enum', "
            "'train', 'scan_or_enum', 0.97, ?)",
            (dumps({"background": 0.01, "scan_or_enum": 0.99}),),
        )
        c.execute(
            "INSERT INTO anomalies (run_id, src, score, rule_label, unusual_json) "
            "VALUES (1, '203.0.113.45', 0.88, 'port_scan', ?)",
            (dumps(["distinct destination ports"]),),
        )
        c.execute(
            "INSERT INTO stories (run_id, src, story_json) VALUES "
            "(1, '203.0.113.45', ?)",
            (dumps({"src": "203.0.113.45", "motive": "Find open services"}),),
        )
        c.execute(
            "INSERT INTO story_ranges (id, run_id, network, sessions, sources_json, "
            "motives_json) VALUES (1, 1, '203.0.113.0/24', 3, ?, ?)",
            (
                dumps(["203.0.113.45"]),
                dumps(["Find open services"]),
            ),
        )
        c.execute(
            "INSERT INTO reports (run_id, filename, kind, title, generated_at, path) "
            "VALUES (1, 'weekly-report-20261113-20261113.html', 'weekly', 'Weekly', "
            "'2026-11-13T16:00:00Z', '/tmp/report.html')"
        )
        payloads = {
            "research_meta": {"timeline": [["2026-11-13 14:00", 1]]},
            "correlation": {
                "meta": {"thresholds": {"scan_targets_60s": 15}},
                "categories": [{"key": "recon", "name": "Recon", "needs_threat": False}],
                "severity": {"medium": 1},
                "alert_timeline": [[100, 1]],
            },
            "ml_metrics": {
                "rows": 1,
                "binary_detector": {"precision": 1.0},
                "multiclass": {"accuracy": 1.0},
                "top_weights": [{"feature": "sequential", "weight": 0.8}],
            },
            "models": {
                "meta": {"sources": 1, "positives": 1, "folds": 2},
                "anomalies": [{"src": "203.0.113.45", "score": 0.88}],
                "comparison": {},
                "importance": [],
            },
            "story": {"ml_quality": {"scan_or_enum": {"f1": 1.0}}},
            "classification": {
                "meta": {"model": "demo"},
                "binary": {"precision": 1.0},
                "multiclass": {"accuracy": 1.0},
                "feature_importance": [],
                "class_importance": {},
                "predictions": [{"src": "203.0.113.45", "p_attack": 0.97}],
            },
        }
        c.executemany(
            "INSERT INTO artifacts (run_id, name, json) VALUES (?, ?, ?)",
            [(1, name, dumps(value)) for name, value in payloads.items()],
        )
        c.commit()

    def test_runs_and_meta(self):
        run = runs.active_run(self.conn)
        self.assertEqual(run["id"], 1)
        self.assertTrue(run["active"])
        self.assertTrue(run["threat_loaded"])
        self.assertEqual(len(runs.list_runs(self.conn)), 1)

        meta = runs.run_meta(self.conn)
        self.assertEqual(meta["sessions"], 3)
        self.assertEqual(meta["sources"], 1)
        self.assertEqual(meta["timeline"], [["2026-11-13 14:00", 1]])

    def test_page_window_allows_full_runs(self):
        from velma_app.repo.common import page_window

        self.assertEqual(page_window(5000), (1000, 0))
        self.assertEqual(page_window(5000, max_limit=10000), (5000, 0))
        self.assertEqual(page_window(50000, max_limit=10000), (10000, 0))

    def test_missing_run_raises(self):
        self.conn.execute("UPDATE runs SET active = 0")
        with self.assertRaises(LookupError):
            runs.active_run(self.conn)
            runs.require_active_run(self.conn)

    def test_sources_decode_and_filter(self):
        source = sources.get_source(self.conn, None, "203.0.113.45")
        self.assertEqual(source["flags"], ["fast_scan", "wide_sweep"])
        self.assertEqual(source["top_ports"], [["22", 2], ["80", 1]])
        self.assertEqual(source["label"], "port_scan")

        self.assertEqual(sources.count_sources(self.conn, label="port_scan"), 1)
        self.assertEqual(sources.count_sources(self.conn, q="Bulgaria"), 1)
        self.assertEqual(sources.count_sources(self.conn, label="beacon"), 0)
        page = sources.source_page(self.conn, limit=10, q="203.0")
        self.assertEqual(page["total"], 1)
        self.assertEqual(page["items"][0]["src"], "203.0.113.45")

    def test_events_filters_pagination_and_stats(self):
        filters = events.EventFilters(src="203.0.113.45", ports="80-443")
        self.assertEqual(events.count_events(self.conn, filters=filters), 2)
        page = events.event_page(self.conn, filters=filters, limit=1, offset=0)
        self.assertEqual(page["total"], 2)
        self.assertEqual(len(page["items"]), 1)
        tuples = events.event_tuples(self.conn, filters=filters, sort="ts", desc=False)
        self.assertEqual(tuples[0][2], "80")
        self.assertEqual(len(tuples[0]), 11)

        stats = events.event_stats(
            self.conn, filters=events.EventFilters(src="203.0.113.45")
        )
        self.assertEqual(stats["total"], 3)
        self.assertEqual(stats["total_bytes"], 900)
        self.assertEqual(stats["sources"], 1)
        self.assertEqual(stats["apps"]["ssh"], 1)
        self.assertEqual(stats["ports"][0][1], 1)
        self.assertEqual(len(stats["minutes"]), 1)

    def test_invalid_port_spec(self):
        with self.assertRaises(ValueError):
            events.parse_port_spec("80-abc")

    def test_event_and_finding_queries_use_indexes(self):
        event_plan = " ".join(
            row["detail"]
            for row in self.conn.execute(
                "EXPLAIN QUERY PLAN SELECT * FROM events "
                "WHERE run_id = ? AND src = ? ORDER BY ts",
                (1, "203.0.113.45"),
            )
        )
        self.assertIn("events_run_src_ts", event_plan)

        finding_plan = " ".join(
            row["detail"]
            for row in self.conn.execute(
                "EXPLAIN QUERY PLAN SELECT * FROM correlation_findings "
                "WHERE run_id = ? AND status = ?",
                (1, "corroborated"),
            )
        )
        self.assertIn("corr_run_status", finding_plan)

    def test_findings_and_correlation_payload(self):
        self.assertEqual(correlation.count_findings(self.conn), 2)
        self.assertEqual(correlation.status_counts(self.conn)["corroborated"], 1)
        findings = correlation.list_findings(self.conn, status="corroborated")
        self.assertEqual(findings[0]["traffic"], ["20 distinct host:port targets in 60 s"])
        self.assertEqual(findings[0]["threat"][0][:5], "scan:")

        payload = correlation.load_correlation(self.conn)
        self.assertEqual(payload["meta"]["thresholds"]["scan_targets_60s"], 15)
        self.assertEqual(payload["categories"][0]["key"], "recon")
        self.assertEqual(len(payload["findings"]), 2)

    def test_behavior_classification_and_models(self):
        case = behavior.get_behavior_case(self.conn, None, "203.0.113.45")
        self.assertEqual(case["verdict"], "incomplete protocol crawler")
        self.assertEqual(case["evidence"], ["334 distinct ports"])
        self.assertEqual(case["label"], "port_scan")

        prediction = classification.get_prediction(self.conn, None, "203.0.113.45")
        self.assertEqual(prediction["p_class"]["scan_or_enum"], 0.99)
        loaded = classification.load_classification(self.conn)
        self.assertEqual(loaded["meta"]["model"], "demo")
        self.assertEqual(loaded["predictions"][0]["src"], "203.0.113.45")

        anomaly = models.get_anomaly(self.conn, None, "203.0.113.45")
        self.assertEqual(anomaly["unusual"], ["distinct destination ports"])
        model_payload = models.load_models(self.conn)
        self.assertEqual(model_payload["meta"]["folds"], 2)

    def test_stories_reports_and_artifacts(self):
        story = stories.get_story(self.conn, None, "203.0.113.45")
        self.assertEqual(story["motive"], "Find open services")
        loaded = stories.load_story(self.conn)
        self.assertEqual(loaded["sources"]["203.0.113.45"]["motive"], "Find open services")
        self.assertEqual(loaded["ip_ranges"][0]["network"], "203.0.113.0/24")
        self.assertEqual(loaded["ml_quality"]["scan_or_enum"]["f1"], 1.0)

        reports_list = reports.list_reports(self.conn)
        self.assertEqual(reports_list[0]["kind"], "weekly")
        self.assertEqual(artifacts.list_artifacts(self.conn)[0], "classification")
        self.assertEqual(artifacts.get_artifact(self.conn, None, "story")["ml_quality"]["scan_or_enum"]["f1"], 1.0)


if __name__ == "__main__":
    unittest.main()
