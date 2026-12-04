# AGENTS.md

Orientation for any AI/code agent working on Velma.

> **Start here:** [`AGENT-README.md`](AGENT-README.md) is the full handover:
> product goal, current state, ML design, metrics, roadmap, open tasks, data
> contracts and verification checklist. This file is the short rule sheet.

## What this project is

Velma is an **investigation-first SOC console for honeypot traffic recorded by a
Palo Alto firewall**. It converts a PAN-OS TRAFFIC CSV export into per-source case
files and an interactive attack path:

```text
first contact → scanning / credential attempts / console / beacon → stop
```

It is not a packet capturer, IDS, SIEM or malware sandbox. It analyzes session
metadata only. Read these before changing behaviour:

1. [`README.md`](README.md)
2. [`docs/DATA-SOURCES.md`](docs/DATA-SOURCES.md)
3. [`docs/INVESTIGATION.md`](docs/INVESTIGATION.md)
4. [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)

## Golden rules

- **Declare runtime dependencies.** Python 3.10+ is required. Add third-party
  packages to `requirements.txt` and pin them; do not rely on globally installed
  packages.
- **Do not commit real telemetry.** `exports/`, `analysis/`, `data/`, `tests/`
  and anything containing real source IPs, firewall rules or credentials must stay
  local. `.gitignore` enforces this. The committed `demo/` data is synthetic.
- **Do not put secrets in files.** Auth is `VELMA_AUTH=user:password`; Grafana
  credentials are environment variables (`VELMA_BASIC_USER`,
  `VELMA_BASIC_PASSWORD`). Never revive a hardcoded password.
- **Keep axes and units on every chart.** Long labels must truncate with a title
  tooltip, not overlap.
- **Escape HTML and JSON.** Use `esc()` for HTML and escape `<` when embedding
  JSON in `<script>`.
- **Preserve the graph contract.** `/investigate/<ip>` needs `behavior.json`,
  `events.json`, `research.json` and the story-builder fields described below.
- **Verdicts are hypotheses.** Never describe a heuristic as proof of a
  compromise, an LLM, or a human operator.

## Commands

```bash
# demo: no data needed
python3 tools/velma_web.py --data demo/analysis --host 127.0.0.1 --port 8080

# regenerate the synthetic demo from scratch
python3 tools/make_demo_data.py --out demo/sample-pan.csv
rm -rf demo/analysis
tools/run_pipeline.sh demo/sample-pan.csv demo/analysis

# real export
tools/run_pipeline.sh /path/to/pan.csv analysis
python3 tools/velma_web.py --data analysis
```

The pipeline expects `python3.12`/3.10+; `run_pipeline.sh` auto-selects
`python3.12` if available. `statistics.fmean` is used, so Python 3.6 is too old.

## Repository map

| Path | Role |
|---|---|
| `tools/velma_web.py` | all HTTP routes, HTML pages, SVG charts, graph JS, APIs |
| `tools/pan_research.py` | CSV → events/dossiers/features/sequences; risk and weak labels |
| `tools/pan_ml.py` | logistic + one-vs-rest + Markov; exports `ml_metrics.json` |
| `tools/pan_classify.py` | supervised source classifier; exports `classification.json` |
| `tools/pan_behavior.py` | phase/timing/verdict engine; exports `behavior.json` |
| `tools/pan_report.py` | standalone weekly HTML report |
| `tools/make_demo_data.py` | synthetic RFC 5737 PAN CSV generator |
| `tools/run_pipeline.sh` | research → ML → behaviour → classification → report |
| `tools/syslog_capture.py` | optional UDP/TCP syslog debug capture |
| `tools/grafana_start.sh` | rootless Podman Grafana launcher |
| `demo/sample-pan.csv` | synthetic input, safe to publish |
| `demo/analysis/*` | generated demo output, safe to publish |
| `docs/` | data, investigation and architecture contracts |
| `deploy/` | systemd user unit + env example |
| `grafana/` | provisioned dashboards + datasource |

## Important code paths

### Web routing

`make_handler()` in `tools/velma_web.py` dispatches paths. The investigation
routes are:

```text
/investigate              -> page_hunt_index()
/investigate/<ip>         -> page_investigate(B, ev, ip)
```

`page_hunt_index()` filters out verdicts starting with `background`, sorts by
automation/risk and renders case cards.

### Attack path story

`build_story(c, rows)`:

- sorts sessions, adds actor → first contact → phases → stop;
- splits phases at gaps > 240 s, max 9 phases;
- merges consecutive same-kind phases within 1800 s;
- classifies with `_hunt_kind()`: flood (5060/SIP), scan (≥20 ports), beacon
  (CV ≤ 0.3, ≥5 sessions, span ≥600 s, ≤3 ports), auth ports, console (SSL/web),
  probe;
- adds `ports_top`, metrics, facts and up to 8 sample sessions per node.

The browser receives this as `<script id="story-data">` and renders it in
`HUNT_JS` (also in `velma_web.py`). Node kinds are `actor`, `contact`, `scan`,
`auth`, `console`, `beacon`, `outbound`, `flood`, `probe`, `stop`.

### Behaviour verdicts

`tools/pan_behavior.py` computes automation score/confidence and verdict text.
The studio and graph rely on `behavior.json["cases"]`. If you change verdict
strings, check `_hunt_cat()` and the studio categories.

### ML pages

`page_ml()` reads every field defensively; `ml_metrics.json` may be missing.
Do not reintroduce precision/recall as the main story. The page is meant to be
explanatory (sigmoid, weights, scatter, rules, worked example, Markov).

`page_classification()` reads `classification.json`. It shows held-out binary
and multi-class metrics, confusion matrices, signed feature weights and a
filterable per-source prediction explorer. The model uses source-behaviour
features only; THREAT evidence is attached after prediction as context. Keep
the weak-label caveat visible: metrics measure agreement with the rule
taxonomy, not proof of compromise.

### Events search

`page_events()` and `filter_events()` support source/destination IP, exact/list/
range ports, app, rule, free-text AND tokens (including `ip:port`, `tcp/445`),
time window, minimum bytes, sorting, pagination and CSV export. If you add a
column, update both the table and `events.csv`.

## Data contracts

- PAN CSV fields and the `events.json` tuple are documented in
  `docs/DATA-SOURCES.md`. The tuple order is fixed:
  `(ts, dst, dport, sport, proto, app, action, bytes, elapsed, end, rule)`.
- `research.json` has `meta`, `dossiers`, `campaigns`, `coordinated`.
- `behavior.json` has `meta` and `cases`; each case has `src`, `country`, `risk`,
  `chain`, `sessions`, `bytes`, `first`, `last`, `span_s`, `verdict`,
  `confidence`, `automation_score`, `evidence`, `features`, `label`, `flags`.
- `classification.json` has `meta`, `binary`, `multiclass`, `feature_importance`,
  `class_importance` and `predictions`. Predictions carry `src`, `predicted`,
  `p_attack`, `p_class`, `confidence`, `reasons`, `rule_label`, `risk` and
  optional THREAT context fields.
- Case `features` include `phases`, `first_events`, `last_events`, `apps`,
  `ends`, timing and payload stats. The graph builder recomputes phases from raw
  events, so it does not depend on those samples.

## Testing checklist

```bash
P=demo/analysis
python3 tools/velma_web.py --data $P --port 8099 &

for u in / /overview /investigate /investigate/203.0.113.45 \
         /traffic /timeline /sources /source/203.0.113.45 \
         /campaigns /matrix /behavior /case/203.0.113.45 \
         /events /classification /ml /reports /events.csv /classification.csv; do
  curl -s -o /dev/null -w "$u %{http_code}\n" "http://127.0.0.1:8099$u"
done
```

Expected: all HTTP 200, no browser console errors, graph node count ≥ 3 for a
flagged case, rebuild of `demo/analysis` reproduces without network access.

## Style

- Keep the dark UI, compact typography and existing CSS variables.
- Keep new pages consistent with the nav and `layout()`.
- Prefer small, explicit helpers over abstractions.
- When changing the visual story, update `docs/INVESTIGATION.md` and screenshots.
- Do not “fix” the honest-limits language: no payloads means no proof of
  exploitation, malware, LLM use or human identity.
