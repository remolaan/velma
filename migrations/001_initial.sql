-- Velma SQLite read model, schema version 1.
-- The importer writes here; the web app opens read-only connections.

CREATE TABLE IF NOT EXISTS runs (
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

CREATE UNIQUE INDEX IF NOT EXISTS one_active_run
  ON runs(active) WHERE active = 1;

CREATE TABLE IF NOT EXISTS sources (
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

CREATE INDEX IF NOT EXISTS sources_run_risk ON sources(run_id, risk);
CREATE INDEX IF NOT EXISTS sources_run_label ON sources(run_id, label);

CREATE TABLE IF NOT EXISTS events (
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

CREATE INDEX IF NOT EXISTS events_run_src_ts ON events(run_id, src, ts);
CREATE INDEX IF NOT EXISTS events_run_ts ON events(run_id, ts);
CREATE INDEX IF NOT EXISTS events_run_dst ON events(run_id, dst);
CREATE INDEX IF NOT EXISTS events_run_dport ON events(run_id, dport);

CREATE TABLE IF NOT EXISTS behavior_cases (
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

CREATE TABLE IF NOT EXISTS predictions (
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

CREATE TABLE IF NOT EXISTS correlation_findings (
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

CREATE INDEX IF NOT EXISTS corr_run_category ON correlation_findings(run_id, category);
CREATE INDEX IF NOT EXISTS corr_run_status ON correlation_findings(run_id, status);
CREATE INDEX IF NOT EXISTS corr_run_src ON correlation_findings(run_id, src);

CREATE TABLE IF NOT EXISTS anomalies (
  run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  src TEXT NOT NULL,
  score REAL,
  rule_label TEXT,
  unusual_json TEXT NOT NULL,
  PRIMARY KEY (run_id, src)
);

CREATE TABLE IF NOT EXISTS stories (
  run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  src TEXT NOT NULL,
  story_json TEXT NOT NULL,
  PRIMARY KEY (run_id, src)
);

CREATE TABLE IF NOT EXISTS story_ranges (
  id INTEGER PRIMARY KEY,
  run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  network TEXT NOT NULL,
  sessions INTEGER,
  sources_json TEXT NOT NULL,
  motives_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS artifacts (
  run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  json TEXT NOT NULL,
  PRIMARY KEY (run_id, name)
);

CREATE TABLE IF NOT EXISTS reports (
  run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  filename TEXT NOT NULL,
  kind TEXT NOT NULL,
  title TEXT,
  generated_at TEXT,
  path TEXT,
  PRIMARY KEY (run_id, filename)
);
