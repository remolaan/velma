# Velma Migration Plan

## Flask + Jinja2 + SQLite behind Caddy

Status: proposal for separate implementation agents.  
Target branch: `migration/flask-sqlite` (do not migrate directly on `main`).

---

## 1. Recommendation

Use **Flask + Jinja2 + SQLite**, served by **Gunicorn** behind **Caddy**.

### Why Flask

- Velma is a server-rendered investigation console, not an async API service.
- The current app is synchronous request/response code; Flask maps to that model.
- SQLite access is synchronous and read-mostly, which fits Flask naturally.
- Jinja2 is native to Flask and can replace the large inline HTML string builders
  incrementally.
- The migration can use a "strangler" approach: keep existing page renderers
  available while routes move to Flask one at a time.
- Fewer moving parts than FastAPI: no async/sync database boundary, no Pydantic
  model layer, no ASGI worker choices, no event-loop debugging.

### Why not FastAPI

FastAPI is the better choice only if Velma becomes API-first, adds many external
async services, websockets/streaming, or a separate JavaScript frontend. It does
not provide a meaningful advantage for Jinja2 pages backed by local SQLite, and
it adds async complexity to an otherwise synchronous app.

### Target stack

| Layer | Choice |
|---|---|
| Web framework | Flask 3.x |
| Templates | Jinja2 |
| Database | SQLite 3 via stdlib `sqlite3` |
| App server | Gunicorn, sync workers |
| Reverse proxy / TLS | Caddy 2 |
| Charts | Existing pure-Python SVG helpers |
| Tests | `unittest` plus Flask test client and route smoke tests |
| Python | 3.12 recommended; 3.10+ supported |

Do not introduce SQLAlchemy in the first migration. Use parameterized `sqlite3`
queries and a small repository layer. An ORM can be added later if it proves
useful.

---

## 2. Scope and constraints

### In scope

- Replace the stdlib HTTP server with Flask.
- Move page layout and page bodies to Jinja2 templates.
- Move static CSS/JS out of Python strings into `static/`.
- Import analysis JSON into SQLite.
- Serve pages, filters, CSV exports, JSON APIs and reports from SQLite.
- Add Caddy and Gunicorn deployment configuration.
- Keep the legacy server runnable during the migration for comparison/rollback.

### Out of scope

- Do not change classifier, anomaly, correlation or story algorithms.
- Do not change the meaning of weak labels or the monitor-only firewall policy.
- Do not commit real telemetry, credentials, private exports or production data.
- Do not port private production-only extensions (`csoc_web.py`, `pan_threat.py`,
  syslog helpers, `/threats`) into the public repo unless explicitly requested.
- Do not build a SPA, authentication system or multi-user case-management
  workflow in this migration.

### Data rule

JSON remains the pipeline output contract. SQLite is a **read model** for the web
app, populated after the pipeline runs. This keeps the analysis tools independent
and lets the DB be rebuilt at any time.

```text
PAN CSV -> existing pipeline -> analysis/*.json
                                      |
                                      v
                              tools/import_analysis.py
                                      |
                                      v
                              instance/velma.sqlite3
                                      |
                                      v
                                Flask + Jinja2
```

---

## 3. Target repository layout

```text
velma/
├── velma_app/
│   ├── __init__.py           # create_app()
│   ├── config.py             # env, DB path, auth
│   ├── db.py                 # connection, transactions, PRAGMAs
│   ├── auth.py               # HTTP basic auth
│   ├── repo/
│   │   ├── runs.py
│   │   ├── sources.py
│   │   ├── events.py
│   │   ├── behavior.py
│   │   ├── classification.py
│   │   ├── correlation.py
│   │   ├── models.py
│   │   ├── stories.py
│   │   └── reports.py
│   ├── routes/
│   │   ├── pages.py
│   │   ├── investigate.py
│   │   ├── detections.py
│   │   ├── logs.py
│   │   ├── reports.py
│   │   ├── api.py
│   │   └── health.py
│   ├── services/
│   │   ├── charts.py         # wrapper around tools/velma_charts.py
│   │   ├── formatting.py
│   │   ├── filters.py
│   │   └── story_builder.py  # wrapper around tools/velma_story.py
│   ├── templates/
│   │   ├── base.html
│   │   ├── partials/
│   │   │   ├── nav.html
│   │   │   ├── filters.html
│   │   │   ├── kpi.html
│   │   │   ├── table.html
│   │   │   └── pagination.html
│   │   └── pages/
│   │       ├── dashboard.html
│   │       ├── overview.html
│   │       ├── sources.html
│   │       ├── source.html
│   │       ├── events.html
│   │       ├── story_index.html
│   │       ├── story.html
│   │       ├── correlation.html
│   │       ├── models.html
│   │       ├── reports.html
│   │       ├── classification.html
│   │       └── ml.html
│   ├── static/
│   │   ├── css/velma.css
│   │   └── js/
│   │       ├── app.js
│   │       ├── filters.js
│   │       └── story.js
│   └── wsgi.py
├── migrations/
│   └── 001_initial.sql
├── tools/
│   ├── import_analysis.py    # JSON -> SQLite
│   └── ...                   # existing pipeline, mostly unchanged
├── instance/                 # gitignored; velma.sqlite3 lives here
├── Caddyfile
├── requirements.txt          # Flask, Gunicorn, pinned
└── deploy/
    ├── velma-web.service
    └── velma.env.example
```

Keep `tools/velma_web.py` until parity is verified. Then remove it in a dedicated
cleanup commit.

---

## 4. SQLite design

Database file: `instance/velma.sqlite3` by default, overridable with
`VELMA_DB`.

Connection settings:

```sql
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;
```

The app is read-only during normal requests. Only the importer writes.

### Core tables

```sql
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

CREATE UNIQUE INDEX one_active_run
  ON runs(active) WHERE active = 1;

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

CREATE INDEX events_run_src_ts ON events(run_id, src, ts);
CREATE INDEX events_run_ts ON events(run_id, ts);
CREATE INDEX events_run_dst ON events(run_id, dst);
CREATE INDEX events_run_dport ON events(run_id, dport);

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

CREATE INDEX corr_run_category ON correlation_findings(run_id, category);
CREATE INDEX corr_run_status ON correlation_findings(run_id, status);
CREATE INDEX corr_run_src ON correlation_findings(run_id, src);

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
```

Store only derived, non-secret artifacts. Keep the original JSON files on disk for
debugging and reprocessing.

### Import rules

- `tools/import_analysis.py --analysis analysis --db instance/velma.sqlite3`.
- Validate required files before writing.
- Insert one new `runs` row and all child rows in one `BEGIN IMMEDIATE` transaction.
- Set the new run active and the previous run inactive in the same transaction.
- Preserve historical runs; prune only with an explicit `--prune` flag.
- Abort on schema/version mismatch.
- Use `json.dumps(..., separators=(",", ":"))` for JSON columns.
- Record source row counts and verify them after import.

---

## 5. Route map

### Pages

| Current route | Flask endpoint |
|---|---|
| `/` | `pages.dashboard` |
| `/overview` | `pages.overview` |
| `/traffic` | `pages.traffic` |
| `/timeline` | `pages.timeline` |
| `/sources` | `pages.sources` |
| `/source/<ip>` | `investigate.source` |
| `/campaigns` | `pages.campaigns` |
| `/matrix` | `pages.matrix` |
| `/behavior` | `investigate.behavior` |
| `/case/<ip>` | `investigate.case` |
| `/investigate` | `investigate.index` |
| `/investigate/<ip>` | `investigate.detail` |
| `/story` | `investigate.story_index` |
| `/story/<ip>` | `investigate.story` |
| `/correlation` | `detections.correlation` |
| `/models` | `detections.models` |
| `/reports` | `reports.index` |
| `/reports/incident` | `reports.incident` |
| `/reports/<weekly-file>` | `reports.weekly` |
| `/classification` | `detections.classification` |
| `/ml` | `detections.ml` |
| `/events` | `logs.events` |
| `/healthz` | `health.check` |

### Exports

| Current route | Flask endpoint |
|---|---|
| `/events.csv` | `logs.events_csv` |
| `/classification.csv` | `detections.classification_csv` |
| `/classification-report` | `detections.classification_report` |
| `/reports/findings.csv` | `reports.findings_csv` |

### JSON APIs

Port all `/api/*` routes to Flask `jsonify` endpoints. Preserve response keys
and Grafana field names. The `/api/grafana/source*` routes should query indexed
source/event rows directly instead of scanning full JSON files.

### Compatibility

- Keep trailing-slash behavior equivalent.
- Keep CSV download headers and CSV-injection protection.
- Keep `/healthz` unauthenticated.
- Keep the optional `/grafana/*` proxy initially, then move it to Caddy if
  simpler.

---

## 6. Phased migration

### Phase 0 — Freeze a baseline

Owner: QA agent.

- Capture current route responses from demo data.
- Save screenshots for dashboard, sources, source, story, correlation, models,
  reports and events.
- Record status codes, titles, CSV headers and API JSON keys.
- Run existing unit tests and route smoke tests.
- Add a `migration-baseline/` local artifact (gitignored) or commit only small,
  synthetic expected JSON snapshots.

Exit criteria: repeatable baseline commands and known-good screenshots.

### Phase 1 — Flask skeleton

Owner: foundation agent.

- Add Flask and Gunicorn to `requirements.txt`.
- Create `velma_app/__init__.py` with `create_app()`.
- Add config for `VELMA_DB`, `VELMA_AUTH`, `SECRET_KEY`.
- Add basic auth parity and `/healthz`.
- Add Jinja base template, sidebar, section tabs and CSS/JS static files.
- Add a temporary legacy bridge for unconverted pages.
- Add test client smoke tests for every route.

Exit criteria: Flask serves all existing URLs with parity; auth tests pass; legacy
server still runnable.

### Phase 2 — SQLite importer and repository

Owner: database agent.

- Add `migrations/001_initial.sql`.
- Add `tools/import_analysis.py`.
- Add `velma_app/db.py`.
- Add repository functions returning the same shapes as current loaders.
- Import `demo/analysis` and verify row counts.
- Add an integration test that imports demo JSON and compares counts and sample
  values.
- Add import step to `tools/run_pipeline.sh` or a documented post-pipeline command.

Exit criteria: demo data round-trips into SQLite; repository parity tests pass;
no algorithm changes.

### Phase 3 — Convert pages to Jinja2

Run several page agents in parallel only after Phase 1 and Phase 2 are merged.
Each agent owns distinct templates and routes.

Group A — Dashboard and statistics:
- dashboard, overview, traffic, timeline.

Group B — Investigate:
- sources, source dossier, behavior, case, investigate graph, story index,
  story detail.

Group C — Detections:
- correlation, models/anomalies, matrix, campaigns.

Group D — Logs and exports:
- events, events CSV, filters, sorting, pagination.

Group E — Reports and ML:
- reports index, incident report, weekly report, classification, ML lab,
  classification CSV/report.

Rules:
- Use Jinja autoescaping. Mark generated SVG/HTML as safe only from trusted
  helpers.
- Keep axes, labels and units unchanged.
- Keep the existing chart and story builder libraries; wrap them, do not rewrite
  their math.
- Prefer SQL filtering/aggregation over loading full JSON in Python.
- Add tests for each converted route.

Exit criteria: all pages render from SQLite through Jinja2; no legacy page
renderer remains on the migrated routes.

### Phase 4 — APIs and Grafana

Owner: API agent.

- Port `/api/*` endpoints to Flask.
- Preserve JSON keys and ordering behavior where Grafana depends on it.
- Query SQLite with indexed filters.
- Add API contract tests.
- Configure Grafana `root_url` for Caddy.
- Keep `/grafana/*` proxy until Caddy routing is verified.

Exit criteria: Grafana dashboard panels load; API contract tests pass.

### Phase 5 — Production deployment

Owner: deployment agent.

- Add `Caddyfile` and update `deploy/velma-web.service`.
- Run Gunicorn on `127.0.0.1:8081` initially.
- Keep the current service on `127.0.0.1:8080` as rollback.
- Configure Caddy to proxy the public hostname to the selected upstream.
- Keep app Basic auth enabled until Caddy auth is explicitly adopted.
- Verify 401 unauthenticated and 200 authenticated.
- Verify `/healthz`, all pages, CSV exports and JSON APIs.
- Verify no real test source appears in public output.
- Back up the old service, DB and analysis JSON before cutover.
- Switch Caddy upstream only after parity checks.

Exit criteria: production traffic served by Flask + Gunicorn + Caddy; rollback
tested; old service still available for one rollback window.

### Phase 6 — Cleanup

Owner: foundation agent.

- Remove unused stdlib HTTP server code.
- Remove inline CSS/JS duplication.
- Update README, architecture, pipeline and deployment docs.
- Update screenshots.
- Remove legacy bridge and dead imports.
- Final security, dependency and route audit.

---

## 7. Agent work packages

### Agent F — Foundation

Files owned:
- `velma_app/__init__.py`, `config.py`, `auth.py`, `wsgi.py`
- `velma_app/templates/base.html`, `partials/nav.html`
- `velma_app/static/css/velma.css`
- `velma_app/static/js/app.js`
- `requirements.txt`
- foundation tests

Do not edit page-specific templates after Phase 1 without coordination.

Acceptance:
- App factory works.
- All routes return the legacy bridge or a real page.
- Auth parity and health check.
- Test client smoke suite.

### Agent DB — Database and importer

Files owned:
- `migrations/001_initial.sql`
- `velma_app/db.py`
- `velma_app/repo/*`
- `tools/import_analysis.py`
- importer/repository tests

Acceptance:
- Demo import succeeds.
- Row counts match JSON.
- Active-run switching is atomic.
- Queries use indexes for events and findings.

### Agent UI-A — Dashboard and statistics

Files owned:
- `velma_app/routes/pages.py` for dashboard/overview/traffic/timeline
- matching templates and service helpers

Acceptance:
- Screenshots match baseline layout and content.
- All charts keep axes, labels and units.
- No full JSON loads for page requests.

### Agent UI-B — Investigate and stories

Files owned:
- `velma_app/routes/investigate.py`
- source, case, behavior, investigate, story templates
- story static JS

Acceptance:
- `/story` index links work.
- Detail pages, graph, zoom/replay and evidence panels work.
- Source dossier links and query filters preserve behavior.

### Agent UI-C — Detections

Files owned:
- `velma_app/routes/detections.py`
- correlation, models, matrix, campaigns templates

Acceptance:
- Category filters and status counts remain correct.
- Weak-label caveats remain visible.
- No “blocked” firewall metrics are introduced.

### Agent UI-D — Logs and exports

Files owned:
- `velma_app/routes/logs.py`
- events template and filter JS
- CSV export helpers

Acceptance:
- Source/destination/port/protocol/app/action filters work.
- Pagination and sorting work.
- CSV headers and injection protection preserved.

### Agent UI-E — Reports and ML

Files owned:
- `velma_app/routes/reports.py`
- reports, classification, ML templates
- report/CSV helpers

Acceptance:
- Reports and incident view work.
- Classification and ML pages render from DB artifacts.
- Download headers preserved.

### Agent API — JSON and Grafana

Files owned:
- `velma_app/routes/api.py`
- API tests

Acceptance:
- Key-for-key compatibility for Grafana endpoints.
- `/healthz` unauthenticated.
- Query latency acceptable on production-size data.

### Agent Deploy — Caddy, Gunicorn, systemd

Files owned:
- `Caddyfile`
- `deploy/velma-web.service`
- `deploy/velma.env.example`
- deployment docs

Acceptance:
- New service runs on localhost.
- Caddy config validates with `caddy validate`.
- Rollback command documented and tested.
- No secret is committed.

### Agent QA — Parity and security

Files owned:
- `tests/` migration tests
- smoke scripts
- test-only fixtures

Acceptance:
- All routes pass.
- No console errors.
- No test IP in public output.
- No secrets in git.
- Performance and screenshot reports delivered.

---

## 8. Testing plan

### Unit and integration

- Keep existing `tools/test_velma.py` passing.
- Add importer tests using `demo/analysis`.
- Add repository tests for counts, active run, filters, pagination.
- Add Flask test-client tests for every route.
- Add API schema tests for Grafana endpoints.
- Add auth tests: unauthenticated `401`, authenticated `200`, `/healthz` `200`.

### UI parity

- Compare screenshots at desktop and mobile widths.
- Verify navigation, tabs, tables, charts and graph interactions.
- Verify 404 pages and malformed IP handling.
- Verify CSV downloads open correctly.

### Security

- Jinja autoescape on by default.
- No `|safe` on untrusted data.
- Keep HTML escaping for embedded story JSON.
- Keep CSV formula-injection protection.
- Never expose DB path, environment files or auth values.
- Confirm the owner-confirmed test source is absent from public pages and reports.

### Performance

- Production reference: ~65k sessions, ~2.5k sources.
- Target: page HTML generation under 300 ms locally after warm-up.
- Use SQL filters and indexes; avoid loading multiple MB of JSON per request.
- Keep gzip/Brotli compression at Caddy and optionally app-level gzip for direct
  clients.

---

## 9. Deployment sketch

### Gunicorn

```bash
gunicorn \
  --workers 2 \
  --threads 4 \
  --bind 127.0.0.1:8081 \
  --access-logfile - \
  --error-logfile - \
  velma_app.wsgi:app
```

SQLite is read-mostly, so multiple read workers are acceptable. The importer must
be the only writer and should run during a maintenance window or with WAL enabled.

### Caddy

```caddyfile
velma.example.com {
    encode zstd gzip
    reverse_proxy 127.0.0.1:8081

    header {
        X-Content-Type-Options nosniff
        Referrer-Policy same-origin
        X-Frame-Options SAMEORIGIN
    }
}
```

Keep Grafana behind a separate route or the app proxy until verified:

```caddyfile
handle /grafana/* {
    reverse_proxy 127.0.0.1:3000
}
```

Do not expose Gunicorn directly to the network. Bind it to localhost.

### Cutover

1. Start Flask on 8081.
2. Run smoke and parity tests.
3. Point Caddy at 8081.
4. Verify live routes and auth.
5. Keep old service on 8080 for rollback.
6. Roll back by switching Caddy back to 8080.

---

## 10. Acceptance criteria for the whole migration

- All existing routes and exports work.
- All pages are rendered by Flask + Jinja2.
- Normal page requests read from SQLite.
- The analysis pipeline still produces the same JSON contracts.
- Demo import is reproducible.
- Auth and `/healthz` behavior match current production.
- Grafana panels still load.
- No real telemetry, secrets or test source are committed.
- Weak-label and monitor-only language is preserved.
- Screenshots and docs are updated.
- Rollback is documented and tested.

---

## 11. Risks and mitigations

| Risk | Mitigation |
|---|---|
| Big-bang rewrite breaks many pages | Strangler migration with legacy bridge and route-by-route parity |
| Jinja conversion changes layout | Baseline screenshots and text assertions |
| SQLite schema misses nested fields | Keep `dossier_json`, `case_json`, `story_json` plus normalized hot fields |
| Import affects live readers | Atomic run switch, WAL, single writer |
| Multiple agents edit shared templates | Foundation agent owns shared files; page agents own only their templates |
| Grafana API breaks | Contract tests for every `/api/grafana/*` route |
| Auth regression | Test 401/200 on every deployment |
| Private data leaks into public repo | CI secret/telemetry scan; demo fixtures only |
| Caddy/TLS misconfiguration | Validate config, stage on alternate port, keep rollback upstream |

---

## 12. Assumptions

- One production host; no horizontal scaling required in the first migration.
- SQLite is sufficient for ~65k sessions and ~2.5k sources.
- Basic auth remains the only user authentication for now.
- Caddy terminates TLS and proxies to Gunicorn on localhost.
- The existing analysis pipeline remains the source of JSON artifacts.
- Private production extensions are handled separately and are not part of the
  public migration.
