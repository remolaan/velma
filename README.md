# Velma

**Investigation-first console for honeypot + firewall telemetry.**

Velma turns raw PAN-OS TRAFFIC sessions from a T-Pot honeypot network into
replayable attack stories: **first contact → port sweep → credential attempts →
console activity → stop**. Instead of another wall of charts, it gives you case
files you can open, a node-by-node path, session evidence and a replay timeline.

> This is an independent project. The name is a working codename; no media
> franchise is affiliated with or endorses it.

![Investigation Studio](docs/screenshots/studio.png)

![Interactive attack path](docs/screenshots/attack-path.png)

![ML source classification](docs/screenshots/classification.png)

## Why it exists

A firewall table answers “what happened?”. It does not answer “what is this
attacker doing, in what order, and where did it stop?”.

Velma is built around that question:

- **Case finder** — live search by IP, country or verdict. An exact IP jumps
  straight to its case; text searches filter as you type.
- **Command palette** — press `Ctrl/Cmd+K` or `/` on any page, then use the arrow
  keys and Enter to open a case or source.
- **One case page** — summary, SOC triage, radar profile, attack path,
  fingerprint, evidence and the full raw session log in one place.
- **Attack path** — first packet, activity phases, ports, applications,
  credential attempts and the final end reason, drawn as a node graph.
- **Evidence drawer** — click any node to see the sessions behind it.
- **Replay** — walk the case in time, scrub the timeline, jump with the minimap.
- **Behaviour and ML** — automation score, confidence, behavioural verdict,
  supervised classifier likelihood and the reasons behind it.
- **Raw event search** — IP, port ranges, app, rule, free text, time and bytes.
- **Reports** — self-contained weekly HTML threat report.

## Data sources

Velma consumes **PAN-OS TRAFFIC log exports** (CSV) from traffic that reaches a
honeypot estate. The honeypot (T-Pot services such as Cowrie, Dionaea, Honeyd,
etc.) is the destination; the Palo Alto firewall is the sensor that records the
sessions. Velma does **not** capture packets and does not parse honeypot payloads
or Cowrie login events yet.

```text
Internet
   │
   ▼
Palo Alto firewall (monitor-only for honeypot traffic)
   │  TRAFFIC logs: src, dst, dport, app, bytes, elapsed, end reason, rule, zone
   ▼
T-Pot honeypot network
   │
   ▼
PAN-OS CSV export ──► pan_research.py ──► events.json / research.json
                         │
                         ├──► pan_ml.py      ──► ml_metrics.json
                         ├──► pan_behavior.py──► behavior.json
                         ├──► pan_classify.py──► classification.json
                         └──► pan_report.py  ──► weekly-report-*.html
                                      │
                                      ▼
                              velma_web.py (this UI)
```

The detailed field mapping, zones/NAT rules and privacy notes are in
[`docs/DATA-SOURCES.md`](docs/DATA-SOURCES.md).

## Quick start (synthetic demo, no data needed)

Requires Python 3.10+ and Flask/Gunicorn (`pip install -r requirements.txt`).

```bash
git clone https://github.com/remolaan/velma.git
cd velma
python3 -m pip install -r requirements.txt

# build the SQLite read model from the demo JSON
python3 tools/import_analysis.py --analysis demo/analysis --db instance/velma.sqlite3

# serve it
VELMA_DATA=demo/analysis VELMA_DB=instance/velma.sqlite3 \
  python3 -m velma_app
# open http://127.0.0.1:8081
```

The demo dataset is generated from documentation IP ranges
(`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and is safe to publish.
See `tools/make_demo_data.py`.

### Run against real logs

```bash
# one CSV export -> analysis output
python3 tools/run_pipeline.sh /path/to/pan-traffic.csv analysis

# import the JSON output into the read model
python3 tools/import_analysis.py --analysis analysis --db instance/velma.sqlite3

# serve with Gunicorn
VELMA_DATA=analysis VELMA_DB=instance/velma.sqlite3 \
  python3 -m gunicorn --workers 2 --threads 4 \
  --bind 127.0.0.1:8081 velma_app.wsgi:app
```

`run_pipeline.sh` runs research, ML, behaviour, source classification and report generation in order. The classifier writes `classification.json` and `CLASSIFICATION-REPORT.md`; the UI loads it automatically. JSON stays the pipeline contract; SQLite is a read model that can be rebuilt at any time.

## Pages

The navigation is deliberately short: **Triage**, **Investigate**, **Detections**,
**Sessions**, **Reports**.

| Path | What it shows |
|---|---|
| `/` | Start here: highest-priority sources with radar, ML likelihood, priority and recommendation |
| `/overview` | Aggregate KPIs, timeline, top sources, campaigns and model snapshot |
| `/investigate` | Live case search by IP, country or behaviour |
| `/investigate/<ip>` | Consolidated case: triage, radar, attack path, fingerprint, evidence and raw sessions |
| `/sources` | Searchable source table with class/risk filters and CSV export |
| `/campaigns` | Campaign clusters and coordinated cadence |
| `/matrix` | Observed behaviour mapped to attack stages / ATT&CK |
| `/events` | Raw session search and CSV export |
| `/classification` | Supervised source classifier: held-out metrics, confusion matrices, feature weights, prediction explorer and CSV |
| `/models` | Model overview plus the logistic/Markov lab |
| `/trends` | Anomaly timeline and port-by-hour heatmap |
| `/reports` | Generated weekly reports |

Old bookmarks still work: `/traffic` and `/timeline` redirect to `/overview`;
`/behavior`, `/story`, `/source/<ip>` and `/case/<ip>` redirect to the case
finder or the consolidated case; `/ml` redirects to `/models`.

JSON APIs: `/api/summary`, `/api/sources`, `/api/source/<ip>`, `/api/search?q=`,
plus the `/api/grafana/*` endpoints used by the provisioned dashboards.

## Repository layout

```text
velma/
├── velma_app/              # Flask app: routes, Jinja2 shell, SQLite repositories
│   ├── __init__.py         # create_app() application factory
│   ├── db.py               # read-only SQLite connections
│   ├── repo/               # runs, sources, events, findings, stories, reports
│   ├── routes/             # pages, investigate, detections, logs, reports, api
│   └── services/           # SQLite payloads + chart/story helper adapters
├── migrations/
│   └── 001_initial.sql     # SQLite read-model schema
├── tools/
│   ├── import_analysis.py  # JSON analysis -> SQLite read model
│   ├── velma_web.py        # legacy console, kept for rollback/parity
│   ├── pan_research.py     # dossiers, events, features, sequences, campaigns
│   ├── pan_ml.py           # binary/multiclass logistic + Markov models
│   ├── pan_classify.py     # supervised source classifier + metrics
│   ├── pan_behavior.py     # phase/verdict/automation rule engine
│   ├── pan_report.py       # self-contained weekly HTML report
│   ├── make_demo_data.py   # synthetic PAN CSV generator
│   ├── run_pipeline.sh     # research → ML → behaviour → report
│   ├── syslog_capture.py   # UDP/TCP syslog capture helper
│   └── grafana_start.sh    # rootless Podman Grafana helper
├── demo/                   # synthetic CSV + generated analysis
├── docs/                   # data sources, investigation, architecture, pipeline
├── deploy/                 # systemd unit + env example
├── grafana/                # dashboards and provisioning
├── AGENT-README.md         # full agent handover and roadmap
├── AGENTS.md               # short orientation for AI/code agents
└── README.md
```

## Security

- Bind to `127.0.0.1` unless you really need LAN exposure.
- Set HTTP basic auth with `VELMA_AUTH=user:password` (or `--auth`).
- Use a reverse proxy with TLS for anything public.
- The app is read-only over static analysis output; it does not execute input.
- Never commit real exports, `analysis/` output or credentials. `.gitignore`
  excludes them.

## Honest limits

- **No payloads.** PAN TRAFFIC logs have no user-agent, command line, keystrokes
  or exploit payload. “LLM-driven” versus “slow human” cannot be proven from
  this data; verdicts are behaviour-based hypotheses.
- **Weak labels.** ML classes are derived from the same heuristics, so metrics
  measure triage consistency, not ground truth.
- **Monitor-only.** There are no “blocked” metrics; the firewall is a sensor.
- **Small demo.** The synthetic demo is for UI/plumbing, not threat statistics.

## Documentation

- [`AGENT-README.md`](AGENT-README.md) — full handover for another AI/code agent:
  goals, current state, ML details, roadmap, tasks and invariants.
- [`docs/DATA-SOURCES.md`](docs/DATA-SOURCES.md) — where data comes from, fields,
  zones, NAT, export/privacy notes.
- [`docs/INVESTIGATION.md`](docs/INVESTIGATION.md) — how the attack path, phases,
  verdicts and replay work.
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — components, data contracts,
  request flow.
- [`docs/PIPELINE.md`](docs/PIPELINE.md) — full command reference and limits.
- [`AGENTS.md`](AGENTS.md) — rules and map for another AI/code agent.

## License

MIT. See [`LICENSE`](LICENSE).

## Log correlation

`/correlation` maps TRAFFIC and optional THREAT evidence to seven attack categories:

```bash
tools/run_pipeline.sh demo/sample-pan.csv analysis demo/sample-threat.csv
```

`demo/sample-threat.csv` is synthetic. ACC-style context is recomputed from the
TRAFFIC export and is not counted as independent corroboration.

`/reports` shows a report dashboard for the same findings, with a printable
incident report (`/reports/incident`, print to PDF from the browser) and a CSV.

## Anomaly detection

`/models` ranks unusual sources with an Isolation Forest and compares a Random
Forest with logistic regression (`tools/pan_models.py`, standard library only).
Supervised scores use rule-derived weak labels.

Tests: `python3 -m unittest discover -s tools`

## Attack stories

`/story` shows each source from first request to last, with a zoomable graph,
port and IP ranges, a likely motive (an inference, not a fact) and an ML type.
