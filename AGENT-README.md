# Velma — Agent README

**Read this first if you are an AI/code agent picking up Velma.**

This document is the full handover: what the project is, why it exists, what is
already built, what the owner wants next, how the data and models work, and where
the sharp edges are. It is intentionally more detailed than `README.md`.

- **Public repository:** <https://github.com/remolaan/velma>
- **Status snapshot:** 2026-12-03
- **Public demo:** runs with synthetic RFC 5737 / private-range data only
- **Private production:** the owner’s deployment, which may contain real
  honeypot/firewall telemetry and additional THREAT-log analysis. That private
  data is **not** in this repository.

If you only remember five things:

1. Velma is an **investigation-first** console, not a generic chart dashboard.
2. The runtime is **Python 3.10+**. Add third-party packages to
   `requirements.txt` and pin them; do not rely on globally installed packages.
3. Never commit real telemetry, credentials, tokens, private exports, test-source
   addresses or `analysis/` output.
4. ML labels are **weak labels** derived from rules. Report model metrics
   honestly; they measure agreement with the rule taxonomy, not ground truth.
5. The firewall is a **monitor-only sensor**. Do not invent “blocked” metrics.

---

> **Latest changes:** read [`docs/CHANGES.md`](docs/CHANGES.md). It is newer than
> this file on UI, routes, pipeline and models.

## 1. What Velma is

Velma turns raw PAN-OS TRAFFIC sessions from a T-Pot honeypot estate into
replayable attack stories:

```text
first contact → port sweep → credential attempts → console activity → stop
```

The key question is not only “what happened?” but:

- What is this source doing, in what order?
- Which ports, applications and protocols did it touch?
- Did it start with reconnaissance, go after credentials, beacon, flood, or stop?
- What evidence supports that conclusion?
- What should an analyst open first?

Velma is named after a cartoon investigator, but the project is independent and
not affiliated with any media franchise. The visual style is dark, compact and
case-file oriented: dossiers, evidence drawers, an interactive path, replay and
triage.

---

## 2. The owner’s goal

The owner wants a usable CSOC investigation console for honeypot traffic, with
real machine-learning classification layered on top of the rule engine.

Important product intent:

- **Investigation first.** The UI must tell a story and expose evidence, not just
  count events.
- **All data visible in the web UI.** Tables and raw records matter as much as
  charts.
- **ML, not only rules.** A rule-derived label is acceptable as *weak
  supervision*, but the project must actually train, evaluate and explain a
  model. Do not replace ML with a keyword/status “threat classification” and call
  it ML.
- **Graphical flow.** IP → first contact → ports/scanning → SSH/credential
  attempts → stop.
- **Honest limits.** No payloads, no proof of compromise from metadata alone.
- **Monitor-only firewall.** The firewall records; it does not block honeypot
  traffic in this design.

The owner is also interested in a future threat-log/alert triage layer, but the
first ML deliverable is the **source-behaviour classifier** now in
`tools/pan_classify.py`.

---

## 3. Non-goals

Velma is **not**:

- a packet capturer;
- an IDS or malware sandbox;
- a SIEM replacement;
- a payload/Cowrie command-log parser (yet);
- a system that claims a source is malicious with certainty;
- a firewall policy manager;
- a place to publish real customer or production telemetry.

---

## 4. Current state at a glance

### Implemented in the public repository

- CSV → analysis pipeline for PAN-OS TRAFFIC exports.
- Per-source dossiers, campaigns, coordinated cadence and raw event storage.
- Behavioural case files with phases, timing, automation score and verdicts.
- Interactive attack-path graph with replay, minimap and evidence drawer.
- Raw session explorer with IP/port/app/rule/text/time/bytes search and CSV export.
- Supervised source classifier (`tools/pan_classify.py`) with:
  - binary attack-vs-background detector;
  - one-vs-rest multi-class behaviour classifier;
  - held-out metrics, confusion matrices and calibration histogram;
  - per-source predictions and top reasons;
  - `/classification` page and CSV export;
  - synthetic demo output committed under `demo/analysis/`.
- Existing ML lab (`tools/pan_ml.py`) with logistic models, probability plots,
  weights and a Markov next-stage model.
- Weekly HTML report and Markdown classification report.
- Grafana provisioning and optional reverse proxy.
- Deployment examples for a systemd user service.

### Implemented only in the private production instance

The owner’s private deployment also has a THREAT-log extension:

- PAN-OS THREAT CSV parsing and aggregation;
- `/threats`, `/threat-source/<ip>`, `/threats.csv`, `/threat-report`;
- severity/family/signature/source views;
- THREAT evidence attached to source, case and investigation pages.

The public repository intentionally does **not** contain the private THREAT data,
exports, analysis or the test-source address. Some production UI code may be
ahead of the public repository. If you port a private feature, port the code and
sanitized demo data only.

### Known current gaps

- The classifier covers sources that have TRAFFIC features. Sources that appear
  only in THREAT logs are not scored by the source classifier.
- Multi-class `scan_or_enum` precision is weak compared with background/beacon.
- Labels are rule-derived weak supervision; there is no confirmed ground truth.
- The Markov model is mostly learning repeated states and is not a reliable
  next-move predictor.
- No automated test suite or CI workflow is present.
- The public demo is tiny and synthetic; its perfect scores are not evidence of
  real-world performance.
- The public repository does not yet have the private THREAT pages.

---

## 5. Architecture

```text
PAN-OS TRAFFIC CSV
        │
        ▼
tools/pan_research.py
  ├── events.json          raw sessions, keyed by source IP
  ├── research.json        dossiers, campaigns, coordinated cadence
  ├── ml_features.csv      one row per source, numeric features + weak label
  └── ml_sequences.jsonl   5-minute stage transitions
        │
        ├──────────────► tools/pan_ml.py
        │                  └── ml_metrics.json
        │                     (lab models: logistic + Markov)
        │
        ├──────────────► tools/pan_behavior.py
        │                  └── behavior.json + BEHAVIOUR-REPORT.md
        │
        ├──────────────► tools/pan_classify.py
        │                  └── classification.json
        │                      CLASSIFICATION-REPORT.md
        │
        └──────────────► tools/pan_report.py
                           └── weekly-report-*.html

tools/velma_web.py
  └── reads events/research/behavior/ml/classification
      serves HTML, SVG charts, graph JS and JSON APIs
```

### Component roles

| Component | Role |
|---|---|
| `tools/pan_research.py` | CSV parser, dossier builder, risk rules, weak labels, campaigns, features, sequences |
| `tools/pan_ml.py` | Existing logistic/one-vs-rest/Markov lab; writes `ml_metrics.json` |
| `tools/pan_behavior.py` | Phases, first/last events, automation score, verdict and confidence; writes `behavior.json` |
| `tools/pan_classify.py` | Supervised source classifier; writes `classification.json` and `CLASSIFICATION-REPORT.md` |
| `tools/pan_report.py` | Self-contained weekly HTML report |
| `tools/velma_web.py` | All HTTP routes, pages, SVG charts, graph JS, CSV export and JSON APIs |
| `tools/make_demo_data.py` | Synthetic PAN CSV generator for the public demo |
| `tools/syslog_capture.py` | Optional UDP/TCP syslog debugging helper |
| `tools/run_pipeline.sh` | Research → ML → behaviour → classification → report |
| `grafana/` | Provisioned Grafana dashboards and datasource |

### Private production extension

The private production app may add a THREAT loader and routes. Keep that code
separate from public demo data. A future agent should port the **feature**, not
the private files.

---

## 6. Data sources and privacy

### TRAFFIC logs

PAN-OS TRAFFIC logs contain session metadata such as:

- source and destination IP;
- source and destination ports;
- protocol and App-ID;
- action (allow/deny/reset etc.);
- bytes and elapsed time;
- end reason;
- security rule;
- timestamp.

Velma does **not** capture packets and does not see payloads, user agents,
commands, keystrokes or exploit content. That is why verdicts must stay
hypotheses.

### Honeypot context

The destination is a T-Pot honeypot estate. The firewall is the sensor. In this
design, monitoring honeypot traffic must not break the honeypot.

### THREAT logs (private only)

The private deployment can parse PAN-OS THREAT alerts. These are signature
matches, not proof of compromise. Read direction and severity before attributing
an alert to a source. Public code must not embed real THREAT rows.

### Privacy rules

- Never commit `analysis/`, `exports/`, `data/`, `tests/` or real logs.
- Never commit a real source IP from the owner’s telemetry.
- The owner-confirmed test source must be excluded from traffic and THREAT
  analysis. Its address is intentionally omitted from this document and must
  never be added to the public repository.
- Use only synthetic demo data (`192.0.2.0/24`, `198.51.100.0/24`,
  `203.0.113.0/24`, private ranges) in committed examples.
- Do not commit tokens, passwords, `.env` files or deploy credentials.

---

## 7. Data contracts

### `events.json`

A mapping from source IP to a list of session tuples. The tuple order is fixed:

```text
(ts, dst, dport, sport, proto, app, action, bytes, elapsed, end, rule)
```

Do not change the order without updating `pan_research.py`, `velma_web.py`, the
event search and every consumer.

### `research.json`

Contains `meta`, `dossiers`, `campaigns` and `coordinated`.

A dossier includes:

- source, country, first/last seen;
- sessions, bytes, packets;
- ports, applications, protocols, actions, end reasons;
- port entropy, rates, timing and beacons;
- attack chain;
- flags, label and risk;
- timeline series.

### `behavior.json`

Contains `meta` and `cases`. Each case has:

```text
src, country, risk, chain, sessions, bytes, first, last, span_s,
verdict, confidence, automation_score, evidence, features, label, flags
```

Case features include phases, first/last events, apps, end reasons, timing,
payload-free fingerprint stats and graph data.

### `ml_features.csv`

One row per source. Core columns include:

```text
src, first_seen, sessions, inbound, bytes_per_session, uniq_dports,
uniq_dst, port_entropy, fast_ports_60s, max_rate_60s, iat_mean, iat_cv,
dur_mean, dur_max, pct_allow, pct_rst_client, pct_fin, pct_aged,
pct_tcp, pct_udp, sensitive_ratio, duration_min, completed, label, risk
```

### `classification.json`

Produced by `tools/pan_classify.py`:

```text
meta
binary
multiclass
feature_importance
class_importance
predictions[]
```

Each prediction includes:

```text
src, country, first_seen, rule_label, rule_verdict, risk, target, actual,
split, predicted, p_attack, p_class, confidence, reasons[], sessions,
uniq_dports, threat_alerts, threat_critical, threat_high, threat_top_signature
```

`threat_*` fields are optional context. They are not model features.

### `ml_metrics.json`

The existing lab output. Treat it as explanatory material, not the primary
production classifier.

### `threat.json` (private only)

Private THREAT aggregation. Do not commit.

---

## 8. Commands

### Run the public demo

```bash
git clone https://github.com/remolaan/velma.git
cd velma
python3 tools/velma_web.py --data demo/analysis --host 127.0.0.1 --port 8080
```

Open <http://127.0.0.1:8080>.

### Run the pipeline

```bash
tools/run_pipeline.sh demo/sample-pan.csv demo/analysis
```

Stages:

1. deep analysis (`pan_research.py`);
2. ML lab (`pan_ml.py`);
3. behavioural case files (`pan_behavior.py`);
4. supervised source classification (`pan_classify.py`);
5. weekly report (`pan_report.py`).

### Run individual stages

```bash
python3.12 tools/pan_research.py --csv exports/log.csv --outdir analysis --bin 300
python3.12 tools/pan_ml.py \
  --features analysis/ml_features.csv \
  --sequences analysis/ml_sequences.jsonl \
  --out analysis/ml_metrics.json
python3.12 tools/pan_behavior.py \
  --events analysis/events.json \
  --research analysis/research.json \
  --outdir analysis
python3.12 tools/pan_classify.py \
  --features analysis/ml_features.csv \
  --behavior analysis/behavior.json \
  --research analysis/research.json \
  --outdir analysis
python3.12 tools/pan_report.py \
  --research analysis/research.json \
  --metrics analysis/ml_metrics.json \
  --outdir analysis
```

`pan_classify.py` accepts `--threat analysis/threat.json`; if the file is absent,
THREAT context is simply zero/empty.

### Web routes

| Route | Purpose |
|---|---|
| `/` | Start here: priority sources with radar, ML likelihood and recommendation |
| `/investigate` | Live case search by IP, country or behaviour |
| `/investigate/<ip>` | Consolidated case: triage, attack path, replay, fingerprint, evidence and raw sessions |
| `/overview` | Aggregate KPIs, timeline, top sources, campaigns, ML summary |
| `/sources` | Searchable source table with class/risk filters |
| `/campaigns` | Campaign clusters and cadence |
| `/matrix` | Behaviour mapped to attack stages/ATT&CK |
| `/events` | Raw session search and CSV export |
| `/classification` | Supervised classifier metrics, matrices, weights and predictions |
| `/classification.csv` | Filtered prediction export |
| `/classification-report` | Generated Markdown report |
| `/models` | Model overview plus the logistic/Markov lab |
| `/trends` | Anomaly timeline and port-by-hour heatmap |
| `/reports` | Weekly reports |
| `/api/search?q=` | Ranked typeahead for the command palette |

Legacy routes redirect: `/traffic` and `/timeline` → `/overview`;
`/behavior`, `/story*`, `/source/<ip>` and `/case/<ip>` → the case view;
`/ml` → `/models`. Grafana remains optional and is no longer in the nav.

---

## 9. UI and investigation model

The investigation page is the heart of the product.

- `build_story()` sorts sessions and creates:
  - actor node;
  - first-contact node;
  - activity phases;
  - stop node.
- Phases split on gaps > 240 seconds, max 9 phases.
- Consecutive same-kind phases merge within 1800 seconds.
- Node kinds: `actor`, `contact`, `scan`, `auth`, `console`, `beacon`,
  `outbound`, `flood`, `probe`, `stop`.
- Clicking a node opens session evidence, ports, apps and counts.
- Replay/scrubber walks the path over time.
- The minimap jumps between nodes.

Design invariants:

- Charts must have axes, labels and units.
- Long labels truncate with a tooltip, not overlap.
- Campaign IP chips must distinguish similar addresses, not just show “.45”.
- Escape HTML and JSON. When embedding JSON in `<script>`, escape `<`.
- Do not introduce “blocked” counts. The sensor is monitor-only.
- Keep the dark, compact case-file aesthetic consistent with `CSS`.

---

## 10. ML today

### 10.1 `tools/pan_ml.py` — the lab

This is the original explanatory model:

- binary logistic detector;
- one-vs-rest multi-class logistic;
- Markov next-stage model;
- sigmoid/scatter/probability visualisations;
- weights, worked examples and rule explanations.

Known limitations:

- labels are rule-derived;
- random/simple split concerns;
- multiclass support can be tiny;
- Markov accuracy is inflated by repeated states;
- it should not be presented as proof of compromise.

### 10.2 `tools/pan_classify.py` — the supervised source classifier

This is the current ML deliverable.

**Target**

Binary:

```text
background vs attack
```

Multi-class targets:

```text
background
scan_or_enum          (port_scan + enumeration)
credential_or_flood   (credential_attack + flood)
beacon
outbound_anomaly
```

The model retains `outbound_anomaly` for future data even when it has too few
examples to evaluate.

**Features**

28 source-behaviour features:

```text
sessions, inbound, bytes_per_session, uniq_dports, uniq_dst,
port_entropy, fast_ports_60s, max_rate_60s, iat_mean, iat_cv,
dur_mean, dur_max, pct_allow, pct_rst_client, pct_fin, pct_aged,
pct_tcp, pct_udp, sensitive_ratio, duration_min, completed,
top_share, app_share, zero_pct, peak_sec, active_minutes,
phases_n, sequential
```

Heavy-tailed columns are `log1p`-transformed, then z-scored using training
statistics only.

**Model**

- class-weighted logistic regression;
- one-vs-rest for multi-class;
- L2 regularisation;
- deterministic seed;
- class-balanced sample weights;
- threshold 0.5 for the binary decision.

**Split**

- stratified, source-disjoint 70/30;
- no source appears in both train and test;
- metrics are reported on the held-out test split only.

**Private baseline metrics**

These numbers come from the private TRAFFIC baseline and are **not reproducible
from the public synthetic demo**:

- binary precision **0.732**
- binary recall **0.945**
- binary F1 **0.825**
- ROC-AUC **0.988**
- PR-AUC **0.820**
- multi-class accuracy **0.950**
- macro F1 **0.834** over evaluated classes
- weighted F1 **0.956**
- predicted attacks **261** of 2,472 sources
- high-confidence attack predictions **225**

The weak spot is `scan_or_enum` precision (~0.48): the model recalls scans well
but confuses some background/beacon traffic with scans. Treat scan predictions as
leads.

**THREAT context**

THREAT fields are attached **after prediction** as context. They are intentionally
not training features because the THREAT window and TRAFFIC window are different.
This avoids temporal leakage.

**Caveat shown in the UI**

> Weak labels. The classifier is trained on rule-derived labels. It measures how
> well the model reproduces that taxonomy, not whether an unknown source is
> malicious. Use it as triage evidence alongside the rule verdict and raw
> sessions.

Never remove this caveat.

---

## 11. Future plan

Priorities are not fixed; the owner should confirm. The following is the
recommended order.

### Short term (highest value)

1. **Add automated tests and CI.**
   - route smoke tests for every page and CSV;
   - pipeline reproducibility from `demo/sample-pan.csv`;
   - no-test-IP and no-secret scan;
   - JavaScript parse/console-error check if feasible.

2. **Improve scan precision and calibration.**
   - tune class weights/thresholds on a validation split;
   - add calibration (Platt/isotonic; use a declared library if needed);
   - report precision-recall curves by class;
   - avoid defaulting to “attack” for every high-recall case.

3. **Add alert-level THREAT classification (private first).**
   - aggregate signatures and fields into features;
   - predict behaviour family or severity;
   - keep signature text out of the model or use hashed tokens;
   - do not mix it with source features without a temporal join.

4. **Score THREAT-only sources.**
   - either add an alert-level model, or use a separate threat-source score;
   - do not pretend traffic-feature predictions cover sources with no traffic.

5. **Port the sanitized THREAT feature to the public repo.**
   - code only;
   - synthetic demo rows;
   - no private logs or addresses.

6. **Publish a model card.**
   - intended use, training data window, labels, split, metrics;
   - false-positive/false-negative implications;
   - out-of-scope uses.

### Medium term

1. **Ground truth from honeypot logs.**
   - Cowrie login success/failure, command activity, session lifecycle;
   - join by source/time to create stronger labels;
   - make weak labels a fallback, not the only supervision.

2. **Live ingestion.**
   - PAN-OS syslog → parser → rolling windows;
   - avoid re-reading the entire CSV each cycle;
   - keep raw events and model outputs reproducible.

3. **Model operations.**
   - model version, training timestamp, feature schema hash;
   - drift monitoring and weekly retraining;
   - store metrics so regressions are visible.

4. **Active learning.**
   - let analysts confirm/deny predictions;
   - store feedback separately from raw telemetry;
   - retrain only with reviewed labels.

5. **Richer sequence models.**
   - event-level sequences rather than repeated 5-minute states;
   - hidden Markov / gradient models; declare any new dependency;
   - evaluate next-action prediction honestly.

### Long term

- multi-sensor correlation (PAN-OS, Cowrie, IDS, honeypot services);
- ATT&CK coverage that distinguishes observed from inferred;
- case management, assignment and analyst notes;
- optional response integration — but only after explicit owner approval and
  without changing the monitor-only default;
- containerised deployment and a documented upgrade path.

### ML guardrails

- Declare any new ML dependency in `requirements.txt`. If scikit-learn is used,
  train offline, export coefficients/JSON, and keep training-only packages out of
  the production web process where practical.
- Do not call a keyword engine “ML”.
- Do not report training-set metrics as held-out performance.
- Do not hide class imbalance.
- Do not remove the weak-label caveat.
- Do not use THREAT evidence as a feature without a proper time-aware join.

---

## 12. Tasks another agent can pick up

| Task | Priority | Files | Done when |
|---|---:|---|---|
| Add route/pipeline tests | High | `tests/`, CI | all routes 200, demo pipeline reproducible |
| Tune scan precision | High | `tools/pan_classify.py` | precision improves without collapsing recall; metrics documented |
| Add model card | High | `docs/`, `classification.json` metadata | model card linked from README and classification page |
| Alert-level THREAT classifier | Medium | private `pan_threat.py`, new tool | per-alert predictions with metrics and explanations |
| Score THREAT-only sources | Medium | classification/UI | no unscored source silently appears as background |
| Sanitized THREAT port | Medium | public repo | demo works with synthetic THREAT rows, no private data |
| Ground-truth adapter | Medium | new parser | labels can come from honeypot outcomes |
| Live rolling pipeline | Long | new ingest service | no full-file reread; stable output contract |
| CI secret/telemetry scan | High | CI | fails on tokens, real IPs, `analysis/` commits |

### Definition of done for a new feature

- It works on the synthetic demo.
- It is covered by at least a smoke test or reproducible command.
- It declares any new runtime dependency in `requirements.txt`.
- It does not expose real telemetry, credentials or the test source.
- It updates the relevant docs and screenshots.
- It preserves the monitor-only language.
- It reports uncertainty honestly.

---

## 13. Repository map

```text
velma/
├── AGENT-README.md          # this handover
├── AGENTS.md                # shorter agent rules
├── README.md                # public overview
├── tools/
│   ├── velma_web.py         # web console, SVG charts, graph JS, routes
│   ├── pan_research.py      # CSV → dossiers/features/sequences/events
│   ├── pan_ml.py            # existing logistic + Markov lab
│   ├── pan_classify.py      # supervised source classifier
│   ├── pan_behavior.py      # phases/verdicts/automation
│   ├── pan_report.py        # weekly HTML report
│   ├── make_demo_data.py    # synthetic CSV generator
│   ├── run_pipeline.sh      # full pipeline
│   ├── syslog_capture.py    # optional debug capture
│   └── grafana_start.sh     # rootless Grafana helper
├── demo/
│   ├── sample-pan.csv       # synthetic input
│   └── analysis/            # generated demo output (safe to publish)
├── docs/
│   ├── DATA-SOURCES.md
│   ├── INVESTIGATION.md
│   ├── ARCHITECTURE.md
│   ├── PIPELINE.md
│   └── screenshots/
├── deploy/                  # systemd unit + env example
├── grafana/                 # provisioned dashboards
└── .gitignore               # blocks real telemetry
```

---

## 14. Golden rules

- **Declare runtime dependencies.** Python 3.10+ is required. Add third-party
  packages to `requirements.txt` and pin them; do not rely on globally installed
  packages.
- **No real telemetry in git.** `analysis/`, `exports/`, `data/` and `tests/` are
  local only. `demo/` is synthetic and safe.
- **No secrets in files.** Use environment variables for auth and Grafana
  credentials. Never store a GitHub token in the repository or shell history.
- **Exclude the owner-confirmed test source.** Do not print, commit or analyze
  its address in public material.
- **Escape HTML/JSON.** Use `esc()` and escape `<` in embedded JSON.
- **Charts need axes and units.** No unlabeled bars.
- **Weak labels stay labeled as weak.**
- **Monitor-only.** Do not present blocked metrics.
- **No payload claims.** PAN TRAFFIC metadata cannot prove exploitation, malware
  or human identity.
- **Do not copy prototype code wholesale.** A third-party log-analysis repo was
  reviewed for ideas only; its pipeline was not production-ready.

---

## 15. Verification checklist

Before claiming a change is done:

```bash
P=demo/analysis
python3 tools/velma_web.py --data "$P" --host 127.0.0.1 --port 8099 &
for u in / /overview /investigate /investigate/203.0.113.45 \
         /sources /campaigns /matrix /events /classification \
         /classification.csv /classification-report /models /trends \
         /reports /events.csv; do
  curl -s -o /dev/null -w "$u %{http_code}\n" "http://127.0.0.1:8099$u"
done
```

Expected:

- all routes HTTP 200;
- no browser console errors;
- graph has at least 3 nodes for a flagged case;
- `tools/run_pipeline.sh demo/sample-pan.csv demo/analysis` reproduces without
  network access;
- no real IP, test IP, token or private telemetry appears in the tree.

Also check:

```bash
git grep -nE 'ghp_|github_pat_|AKIA|BEGIN (RSA|OPENSSH) PRIVATE KEY' || true
git status --short
git diff --check
```

---

## 16. Current decisions and open questions

Decisions already made:

- Public repo: `remolaan/velma`.
- Public repo contains code, synthetic demo, docs, deployment and Grafana config.
- Real logs, exports, analysis and tests stay private.
- THREAT analysis is a private production extension for now.
- Source classifier is the first ML deliverable.
- THREAT evidence is post-prediction context, not a training feature.
- Runtime dependencies are declared in `requirements.txt`.
- The firewall remains monitor-only.

Open questions for the owner:

1. Should the sanitized THREAT feature be ported to the public repo?
2. Is an alert-level ML classifier the next priority, or should scan precision and
   ground truth come first?
3. Should the owner provide honeypot login/outcome data for stronger labels?
4. What deployment target is next: systemd, container, or hosted demo?
5. Should analyst feedback be stored for active learning?

---

## 17. Glossary

| Term | Meaning |
|---|---|
| PAN-OS | Palo Alto Networks firewall operating system |
| TRAFFIC | Session metadata log |
| THREAT | Signature/security alert log |
| T-Pot | Honeypot platform used as the monitored destination estate |
| App-ID | PAN-OS application identification |
| Weak label | A label produced by rules/heuristics, not confirmed ground truth |
| Source-disjoint split | Train/test split where an IP never appears in both sets |
| One-vs-rest | Multi-class strategy training one binary classifier per class |
| Monitor-only | Sensor records traffic; it does not block it |
| CSOC | Cyber security operations centre |
| ATT&CK | MITRE ATT&CK technique/stage mapping |

---

## 18. Final note for the next agent

The fastest way to help is usually not to add another chart. It is to make one
investigation question easier to answer with evidence, or to make the existing
model more honest and measurable.

If you are unsure whether a change belongs in the public repo, assume it does not
until the data is synthetic and the test-source/credential checks pass.
