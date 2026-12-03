# Analysis & ML Pipeline

Everything is pure Python 3.10+ standard library — no numpy, pandas or
scikit-learn needed.

```
PAN CSV export ──► pan_research.py ──► research.json        (dossiers, campaigns)
                        │                ml_features.csv    (1 row / source)
                        │                ml_sequences.jsonl (5-min windows)
                        ▼
                   pan_ml.py ────────► ml_metrics.json      (lab scores + weights)
                        │
                        ▼
                   pan_classify.py ──► classification.json  (supervised source model)
                        │                CLASSIFICATION-REPORT.md
                        ▼
                   pan_report.py ────► weekly-report-*.html (self-contained)

pan_research.py ──► events.json ──► pan_behavior.py ──► behavior.json
                                                   └──► BEHAVIOUR-REPORT.md
                                          (first contact, phases, bot/human verdicts)

Live path: Alloy ──► Loki ──► Grafana   (grafana/dashboards/velma-overview.json)
                Alloy/worker ──► Pushgateway ──► Prometheus (risk / stage metrics)

Web app: tools/velma_web.py ──► http://127.0.0.1:8080  (all pages + JSON API)
```

## Web console

Runs as a systemd user service (no root):

```bash
systemctl --user status velma-web
systemctl --user restart velma-web
journalctl --user -u velma-web -n 50
```

Pages:

| Path | Content |
|---|---|
| `/` | Dashboard: sources needing attention, with attack trails |
| `/investigate` | Searchable wall of case files, each opening a replayable attack path |
| `/overview` | KPIs, traffic timeline, class/risk charts, top sources, campaigns, model snapshot |
| `/traffic` | ports, apps, protocols, actions, end reasons, destinations (all with axes) |
| `/timeline` | sessions, bytes and unique sources per minute |
| `/sources` | searchable source table with class filter + risk slider |
| `/source/<ip>` | dossier: timeline, attack chain, ports, apps, end reasons, beacons, full session log |
| `/campaigns` | campaign clusters + coordinated cadence (numbered IP chips with country/sessions) |
| `/matrix` | observed behaviour mapped to attack stages / ATT&CK |
| `/behavior` | per-source bot/human verdicts, automation score, confidence |
| `/case/<ip>` | first contact, activity phases, timing fingerprint, verdict evidence |
| `/investigate/<ip>` | interactive node/path graph: actor → first contact → activity phases (ports, apps, counts) → stop; pan/zoom, click for session evidence, replay/scrub time |
| `/events` | filterable raw session explorer: source/dest IP, ports (exact, list, range), app, rule, free text, time range, min bytes, sortable columns, CSV export |
| `/classification` | supervised source classifier: held-out binary/multi-class metrics, confusion matrices, signed weights, filterable predictions and CSV |
| `/ml` | logistic classifier with sigmoid curve, feature scatter, probability histogram, weights, behaviour classes, pattern-matching rules, automation-score breakdown, worked example, verdict samples, Markov matrix |
| `/reports` | generated weekly HTML and Markdown reports |
| `/api/summary`, `/api/sources`, `/api/source/<ip>` | JSON |

Charts use labelled x/y axes with tick marks and units; long labels are truncated
with a hover tooltip. Behaviour data comes from `tools/pan_behavior.py`.

The investigation graph is pure SVG/JS (no external chart libraries). It groups
sessions into gap-based phases, classifies each phase (port sweep, credentials,
console, beacon, flood, outbound, probe), and narrates the case from first packet
to last. Clicking a node opens its session samples and evidence; replay or the
scrubber walks the path over time. The minimap rail jumps between nodes.

The app reloads `research.json` when its mtime changes, so after
`tools/run_pipeline.sh` the UI updates with no restart.

### Access

The safest default is to keep the console on loopback and use an SSH tunnel or a
TLS reverse proxy:

```bash
python3 tools/velma_web.py --data analysis --host 127.0.0.1 --port 8080
# open http://127.0.0.1:8080
```

Optional HTTP basic auth:

```bash
export VELMA_AUTH='admin:change-me'
python3 tools/velma_web.py --data analysis --host 127.0.0.1 --port 8080
```

For a systemd user service, copy `deploy/velma-web.service` to
`~/.config/systemd/user/`, copy `deploy/velma.env.example` to
`~/.config/velma.env` (chmod 600), then:

```bash
systemctl --user daemon-reload
systemctl --user enable --now velma-web
```

Do not expose port 8080 directly to the internet without TLS and access control.

## Grafana

Grafana 13 runs as a rootless podman container (`grafana`) on host port 3000.
It reads the Velma API through the Infinity datasource.

```bash
podman ps --filter name=grafana
podman logs -f grafana
tools/grafana_start.sh          # recreate the container from scratch
```

| Item | Value |
|---|---|
| URL (proxied, recommended) | `http://127.0.0.1:8080/grafana/` |
| URL (direct) | `http://127.0.0.1:3000/grafana/` |
| Login | Grafana admin; password from your environment/secret store |
| Datasource | `Velma API` (Infinity 4.1.8, parser=backend) |
| Dashboards | **Velma Overview** (14 panels), **Velma Source Dossier** (17 panels) |
| Provisioning | `grafana/provisioning/` (datasource + provider, env-based credentials) |
| Dashboard source | `grafana/dashboards/*.json` |

**Velma Overview** — KPI stats, sessions/minute, top sources, behaviour pie,
top ports, risk table, campaigns, full source table (click a row to open the
dossier), coordinated cadence, per-source activity.

**Velma Source Dossier** — per-IP drill-down: risk/sessions/bytes/ports/entropy
stats, activity-per-minute, attack chain, beacon behaviour, top ports,
App-IDs, end reasons, and the first 1,000 raw session records (time, dst,
dport/sport, proto, app, action, bytes, elapsed, end reason, rule).

Rows in the overview's source tables are clickable and deep-link to
`/d/velma-source/?var-src=<ip>`.

Grafana queries these endpoints on the web app:

```
/api/grafana/meta|timeline|top-sources|classes|risk|ports|campaigns|series
/api/grafana/sources|coordinated|source|source-ports|source-apps|source-end
/api/grafana/source-chain|source-beacons|events
```

All use the same basic-auth credentials. Full raw events are written to
`analysis/events.json` by `pan_research.py`  and served
by `/api/grafana/events?src=<ip>&limit=N`.

### Access through port 8080 (no extra firewall rule)

Grafana is configured with `GF_SERVER_SERVE_FROM_SUB_PATH=true` and
`GF_SERVER_ROOT_URL=http://127.0.0.1:8080/grafana/`. `velma_web.py` proxies
`/grafana/*` to `127.0.0.1:3000`, so it works wherever the Velma console works.
Grafana's own login is used for the proxied path (the app's basic auth is
bypassed there).

Direct port 3000 additionally requires:

```bash
sudo firewall-cmd --permanent --add-port=3000/tcp
sudo firewall-cmd --reload
```

Open the port once (survives until reboot unless `--permanent`):

```bash
sudo firewall-cmd --add-port=3000/tcp
sudo firewall-cmd --permanent --add-port=3000/tcp
```

The dashboard JSON is provisioned as code; edits made in the Grafana UI persist
in the container volume but are overwritten on restart, so change the JSON file
for permanent changes.

## Commands

```bash
# full pipeline on one export
tools/run_pipeline.sh exports/log.csv analysis

# individual stages
python3.12 tools/pan_research.py --csv exports/log.csv --outdir analysis --bin 300
python3.12 tools/pan_ml.py --features analysis/ml_features.csv \
    --sequences analysis/ml_sequences.jsonl --out analysis/ml_metrics.json
python3.12 tools/pan_classify.py --features analysis/ml_features.csv \
    --behavior analysis/behavior.json --research analysis/research.json \
    --outdir analysis
python3.12 tools/pan_report.py --research analysis/research.json \
    --metrics analysis/ml_metrics.json --outdir analysis
```

## Weekly schedule (user crontab)

```cron
0 6 * * 1  cd "$HOME/velma" && tools/run_pipeline.sh /var/log/pan/weekly.csv analysis/weekly
```

Or inside the live pipeline, run `pan_report.py` each Monday against the last
7 days pulled from Loki.

## Outputs

| File | Contents |
|---|---|
| `analysis/research.json` | per-source dossier: ports, entropy, timing, end reasons, chain, beacons, risk |
| `analysis/ml_features.csv` | one row per source, 21 numeric features + weak label + risk |
| `analysis/ml_sequences.jsonl` | 5-min windows: current stage → next stage |
| `analysis/ml_metrics.json` | lab precision/recall/F1, confusion, model weights, caveat |
| `analysis/classification.json` | supervised source predictions, probabilities, reasons, held-out metrics and feature weights |
| `analysis/CLASSIFICATION-REPORT.md` | compact Markdown summary of the source classifier |
| `analysis/weekly-report-*.html` | dark-theme report, no external assets |

## Detection rules

| Flag | Meaning |
|---|---|
| `mass_scan` | ≥30 distinct ports / 60 s |
| `fast_scan` | ≥15 distinct ports / 60 s |
| `wide_sweep` | ≥100 distinct ports overall |
| `slow_sweep` | ≥20 distinct ports overall |
| `credential_attack` | ≥50 sessions on one auth port |
| `service_flood` | ≥50 sessions on SIP 5060 |
| `service_enum` | 5–19 distinct ports (inbound only) |
| `probe` | hits on 4444 / 27999 / 1723 / 9200 / 11211 / 64297 |
| `web_console` | repeated 64297 (T-Pot UI) |
| `rate_spike` | ≥100 sessions / 60 s |
| `beacon` | ≥8 events, inter-arrival CV < 0.25 |
| `outbound_anomaly` | >50 MB to one destination |

## Feature set (ML input)

`sessions, inbound, bytes_per_session, uniq_dports, uniq_dst, port_entropy,
fast_ports_60s, max_rate_60s, iat_mean, iat_cv, dur_mean, dur_max, pct_allow,
pct_rst_client, pct_fin, pct_aged, pct_tcp, pct_udp, sensitive_ratio,
duration_min, completed`

The supervised source classifier adds case-level features `top_share,
app_share, zero_pct, peak_sec, active_minutes, phases_n, sequential`. Heavy-tailed
columns are `log1p`-transformed, then z-scored. The binary detector uses
class-balanced sample weights; the multi-class head is one-vs-rest. Split is
stratified and source-disjoint (70/30), so a source never appears in both train
and test.

## Honest limits

1. **Weak labels.** Classes come from the rules above, so the classifier mostly
   learns the rules. Real supervision needs honeypot ground truth (Cowrie login
   success/failure) and Threat-log verdicts.
2. **Tiny sample.** 2 h 17 m of traffic → 5 scanners, 8 credential attackers.
   Per-class metrics will shift a lot with more data.
3. **Markov accuracy is inflated** (~0.98) because most 5-min bins repeat the
   same stage. Use longer horizons (30–60 min) or event-level chains for a
   meaningful next-move model.
4. **No Threat logs / ACC export** in the current file, so exploitation,
   malware-delivery and blocked-activity rows are empty.

## Path to production

1. Ingest live syslog → Loki (`job="panos"`), JSON-parsed lines.
2. Run `pan_research` logic every 5 min on the last window (not the whole file).
3. Push `pan_risk_score{src}`, `pan_stage_total{stage}`, `pan_predicted_stage`
   to Pushgateway → Prometheus.
4. Import `grafana/dashboards/velma-overview.json` into Grafana.
5. Add Threat logs and honeypot sessions to fill the remaining matrix rows.
6. Retrain weekly and store metrics so you can track model drift.
