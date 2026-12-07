# Change handover for agents

Changes made on top of commit `904f0c8` ("Add full agent handover README").
Where this file and `AGENT-README.md` disagree about UI, routes or pipeline,
this file is newer. The rules in `AGENT-README.md` and `AGENTS.md` still apply:
standard library only, no real telemetry in git, weak labels stay labelled as
weak, monitor-only (no "blocked" metrics), escape all HTML and JSON.

## 1. Goal the work served

The owner supplied a table of seven attack categories, each correlating PAN-OS
Traffic logs, Threat logs and ACC. They then asked for useful plots, reports,
ML detection, interactivity, a full UI redesign (chosen: sidebar, dark only),
icons, and a first-request-to-last attack story with ranges and likely motive.

## 2. Run and verify

```bash
tools/run_pipeline.sh demo/sample-pan.csv analysis demo/sample-threat.csv
python3 tools/velma_web.py --data analysis --host 127.0.0.1 --port 8080
python3 -m unittest discover -s tools        # 11 tests
```

The third pipeline argument (THREAT CSV) is optional. Without it, THREAT-based
results show as "not evaluated" or "not loaded", never as zero.

## 3. New files

| File | Purpose |
|---|---|
| `tools/pan_correlate.py` | TRAFFIC + THREAT correlation per category, writes `correlation.json` |
| `tools/pan_models.py` | Isolation Forest, Random Forest vs logistic (cross-validated), writes `models.json` |
| `tools/pan_story.py` | Per-source story, port and /24 ranges, motive rules, per-type ML, writes `story.json` |
| `tools/velma_charts.py` | SVG charts, filter/tooltip/sort JS, report dashboard, printable report |
| `tools/velma_ui.py` | Sidebar shell, section tabs, theme, home screen, attack trail |
| `tools/velma_story.py` | Attack story pages, activity icons, zoomable graph and replay |
| `tools/test_velma.py` | Unit tests (kept in `tools/` because `/tests/` is git-ignored) |
| `demo/sample-threat.csv` | Synthetic THREAT rows with invented signature names |
| `demo/analysis/{correlation,models,story}.json` | Generated demo output |

## 4. Changed files

- `tools/velma_web.py`: new routes, new shell, `/` is now the dashboard,
  numbered steps on `/investigate/<ip>`, inbound beacons listed separately from
  Command & control on `/matrix`, new palette.
- `tools/run_pipeline.sh`: now 8 stages (6 correlation, 7 models, 8 stories).
- `README.md`, `AGENT-README.md`, `docs/INVESTIGATION.md`, `docs/PIPELINE.md`:
  route and feature notes.

## 5. Routes

| Route | Change |
|---|---|
| `/` | Now the dashboard. The case wall is at `/investigate` |
| `/story`, `/story/<ip>` | New: attack stories |
| `/correlation` | New: seven categories, charts, filters |
| `/models` | New: anomaly ranking and model comparison |
| `/reports` | Now a report dashboard; weekly reports listed below |
| `/reports/incident` | New printable report (`?download=1` to download) |
| `/reports/findings.csv` | New CSV, protected against spreadsheet formulas |

Navigation sections: Dashboard, Investigate, Detections, Logs, Reports
(defined in `SECTIONS` in `velma_ui.py`).

## 6. Data contracts

`correlation.json`: `meta` (sessions, threat_loaded, alerts, linked, unmapped,
thresholds), `categories[]` (key, name, needs_threat), `findings[]` (category,
src, first, last, status, severity, traffic[], threat[], alerts, linked, acc),
`alert_timeline[]`, `severity{}`.

Category keys: `recon ddos appflood webexploit malware c2 blended`.
Status: `corroborated`, `threat only`, `traffic only`.

`models.json`: `meta`, `anomalies[]` (src, score, rule_label, unusual[]),
`comparison` (null if too few examples), `importance[]`.

`story.json`: `sources{ip: {first,last,sessions,targets,ports,port_ranges,
range_count,motive,evidence,confidence,categories,chapters,ml,unusual,ended,
points}}`, `ip_ranges[]`, `ml_quality{}`. `points` is `[start, port, bytes]`,
sampled to at most 1500 per source.

THREAT CSV columns read: `Receive Time`, `Source address`,
`Destination address`, `Session ID`, `Threat/Content Type`, `Severity`, plus a
name (`Threat/Content Name` or aliases) and category (`thr_category` or
aliases). See `load_threat()`.

## 7. Detection rules

Thresholds are in `TH` in `pan_correlate.py`. They are untuned starting values.

- ACC is recomputed from TRAFFIC, so it never counts as corroboration.
- C2 from traffic requires a non-`INTERNET` source zone.
- Web exploit and malware need THREAT alerts.
- Session start is estimated as `Receive Time` minus elapsed time.
- Motive is rule-based inference with evidence and confidence, not fact.
- An ML type is named only if it has 3+ examples, precision and recall of at
  least 0.6 on held-out folds, and probability of at least 0.5. Otherwise
  "unsure". Keep this guard: before it, the demo port scanner was shown as
  "beacon".

## 8. Known limits and open issues

- Not tested on a real PAN-OS export. THREAT column names may differ.
- Demo data is tiny and synthetic; its model scores say nothing about accuracy.
- ML labels come from rules, so scores show agreement with the rules only.
- Times: new pages treat log time as UTC. Older pages use the machine's local
  zone, and committed demo files show a shift (14:00 appears as 08:30).
- Speed on 2,500 random feature rows: models step about 22 s, per-type ML in
  the story step about 65 s. Large traffic files have not been timed.
- Filters do not recalculate headline numbers or time-series charts.
- Inner pages of the old console got the new theme, not new layouts.
- `docs/screenshots/` show the old UI. Grafana was not tested.
- The owner's private deployment has its own THREAT pages. Check for overlap
  before merging into it.

## 9. Suggested next work

1. Run on a real day of logs and tune thresholds against normal traffic.
2. Add confirmed labels from T-Pot Cowrie logs to measure real detection.
3. Use one time zone convention on every page.
4. Reuse the private THREAT parser if it differs from `load_threat()`.

## 10. Commit history
- Add log correlation page for seven attack categories
- Add correlation plots, report dashboard and printable incident report
- Add Isolation Forest, Random Forest comparison, tests; separate inbound beacons
- Fix overlapping axis labels on the anomaly page
- Make correlation, report and anomaly pages interactive
- Redesign console: sidebar sections, dashboard with attack trails, new theme
- Add attack stories: icons, zoomable graph, port and IP ranges, motive, ML type

## 11. Trends (added later)

`/trends` and the dashboard show an anomaly timeline; `/trends` also shows a
destination-port-by-hour heatmap. `tools/velma_trends.py` computes both and
draws them; `pan_correlate.py` stores the result under `trends` in
`correlation.json`. A period is unusual when its sessions or distinct ports
exceed median + max(3.5 × 1.4826 × MAD, 3 × sqrt(median + 1)). Only high values
are flagged, against the whole log, with no hour-of-day baseline. Uses log time
and estimated session start.

## 12. UI refinement (added later)

`tools/velma_refine.py` adds tabs linking every view of one source (Story, Attack
path, Dossier, Case file, Sessions), rebuilds `/models` as review cards (moved
out of `velma_web.py`) and styles the story list. Long tables on pages without
their own filters get a search box; empty tables show a message.

## 13. Investigation workspace (added later)

`tools/velma_cases.py` replaces the node-graph pages. `/investigate` is a case
queue with every source on a shared time axis and a preview panel.
`/investigate/<ip>` plays the attack step by step over a sessions and port plot
(steps still come from `build_story`). `/case/<ip>` is a card layout of the same
case data. The old graph CSS and JS were removed from `velma_web.py`. Times are
aligned to the wall-clock text in `behavior.json`, because epoch values in
`events.json` depend on the time zone of the machine that built them.

## 14. Flask + SQLite migration (added later)

The console now runs on Flask behind Gunicorn. `tools/import_analysis.py` loads
the pipeline JSON into `instance/velma.sqlite3` (schema in
`migrations/001_initial.sql`); page requests open read-only SQLite connections
through `velma_app/db.py` and `velma_app/repo/`.

- `velma_app/__init__.py` is the application factory. It registers Basic auth
  (`VELMA_AUTH` or `CSOC_AUTH`), `/healthz`, every page, export and JSON route.
- `velma_app/services/console.py` builds the payloads the existing chart, story
  and case renderers expect, so the dark UI and "inference, not proof" wording
  are unchanged. Output was verified byte-identical to the legacy console on the
  synthetic demo data.
- `velma_app/routes/` splits dashboard, investigation, detections, logs, reports
  and the `/api/*` endpoints (including the Grafana datasource routes).
- The legacy `tools/velma_web.py` remains runnable for rollback. It is no longer
  the deployed entrypoint.

Run order:

```bash
python3 tools/import_analysis.py --analysis analysis --db instance/velma.sqlite3
VELMA_DATA=analysis VELMA_DB=instance/velma.sqlite3 \
  python3 -m gunicorn --workers 2 --threads 4 --bind 127.0.0.1:8080 velma_app.wsgi:app
```

`deploy/velma-web.service` runs that command under the user systemd instance.
The service should be restarted after each pipeline import so new runs are read
from the same database (the importer marks exactly one run active).
