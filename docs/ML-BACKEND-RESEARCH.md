# Velma ML Backend — Research Report

**Status:** research complete, implementation not started
**Last updated:** 2026-12-04
**Scope:** model selection, feature engineering, evaluation and phased build plan for the Velma ML backend (THREAT + TRAFFIC tracks).

> This report contains aggregate statistics only. No source IPs, firewall rules or
> credentials are included. Model metrics quoted from third-party model cards are
> author-reported and may be inflated by leakage; treat them as upper bounds.

---

## 1. Goal and scope

Design a real ML backend for Velma that:

- scores and classifies **THREAT-log sources** (alert metadata);
- performs **session-level anomaly detection on TRAFFIC logs**;
- uses a real scientific stack (`numpy`, `pandas`, `scikit-learn`, `xgboost`,
  optional `lightgbm`/`shap`/`hdbscan`);
- is honest about weak labels and leakage;
- slots into the existing pipeline without breaking the stdlib-only web console;
- optionally leverages fine-tuned Hugging Face models where they genuinely add value.

Out of scope: packet capture, payload inspection, active blocking, malware
execution. Velma remains monitor-only and hypothesis-driven.

---

## 2. Data profile

### 2.1 TRAFFIC log

| Property | Value |
|---|---|
| Sessions | 19,636 |
| Sources | **1** |
| Destinations | **1** |
| Distinct destination ports | 15,605 |
| Time span | ~4 days |
| Fields | `ts, src, dst, dport, sport, proto, app, action, bytes, elapsed, end, rule` (session metadata only) |
| Existing derived output | `events.json`, `research.json`, `behavior.json`, `ml_features.csv` (28 features), `classification.json` |

**Consequence:** supervised per-source traffic models **cannot** be trained
(one source = one example). Traffic must start **unsupervised**
(session-level), or wait for multi-source data.

### 2.2 THREAT log

| Property | Value |
|---|---|
| Alerts | 65,534 |
| Sources | **5,825** |
| Destinations | 1 |
| Signatures | 226 |
| Time span | ~9 days |
| Severity | 283 critical · 1,309 high · 1,247 medium · 790 low · 61,905 informational |
| Families | web/tls 29,974 alerts / 5,048 srcs · ddos/sip 29,262 / 142 · service exploit 3,705 / 428 · web exploit 962 / 39 · port scan 744 / 530 · other 640 / 296 · malware/c2 247 / 115 |
| Top ports | 5060 (29,181), 21 (1,959), 9001 (1,629), 445 (1,421), 64297 (777), 23 (533) |
| Top countries | DE, US, UK, ES, IR, CH, BE, RU, LK, NL |

**Consequence:** THREAT is the **only immediately trainable supervised dataset**
(5,825 source examples, 7-class family target, severity/risk targets). It is
also strongly imbalanced: ~94% informational, and the SIP/flood family is only
142 sources.

### 2.3 Existing model code

| Script | Model | Features | Status |
|---|---|---|---|
| `pan_ml.py` | binary LR, one-vs-rest LR, first-order Markov | 21 | Markov-only stub on single-class traffic |
| `pan_classify.py` | class-weighted OvR LR | 28 source-behaviour features | exits if <10 rows |
| `pan_behavior.py` | rule engine | — | not ML |
| `pan_threat.py` | ETL/aggregation | — | not ML |

No gradient boosting, calibration, SHAP, clustering or unsupervised models exist
yet.

---

## 3. Problem framing

Two tracks, one shared harness.

### Track A — THREAT (supervised, trainable now)

Targets:

1. **Family classifier** (7 classes): `web/tls`, `ddos/sip`, `service exploit`,
   `web exploit`, `port scan`, `other`, `malware/c2`.
2. **Seriousness binary**: critical/high vs rest.
3. **Risk ranker**: continuous, calibrated score for alert-budget triage.
4. **Campaign clustering** (unsupervised): `HDBSCAN` over source behaviour to
   surface unknown campaigns without labels.
5. **Sequence model** (optional): first-order Markov / gradient-boosted
   next-family.

### Track B — TRAFFIC (unsupervised now, supervised later)

1. **Session anomaly detection**: Isolation Forest, One-Class SVM (SGD),
   autoencoder.
2. **Benign-only novelty head**: fit on `background` sessions, flag outliers.
3. **Source classifier** (blocked until multi-source): reuse the 28-feature
   schema with LightGBM/XGBoost.
4. **Score fusion**: combine rule risk + anomaly score + THREAT context when IPs
   overlap.

---

## 4. Model landscape — tabular NIDS

### 4.1 Evidence from the literature and benchmarks

- Gradient-boosted trees (**XGBoost / LightGBM / CatBoost**) consistently lead on
  tabular flow benchmarks; Random Forest is the strongest robust baseline on
  noisy real honeypot data.
- **Nature Scientific Reports (2026)** multi-service cloud honeypot, 10,900
  sessions over 21 days, 12 algorithms: **Random Forest ranked #1**, F1
  **84.3%** on temporal holdout (days 1–17 → 18–21), **85.9%** under source-IP
  grouped CV, **84.1%** on blinded human relabel. Removing two rule-overlapping
  features still gave **83.8%**. This is the most realistic number for honeypot
  session classification — not 99%.
- **UNSW-NB15** is heavily duplicated/leaky: random splits often report ~99%,
  temporal splits ~87–89%. `koda-nids` reports **89.54%** on the official test
  split (macro-F1 0.89).
- **CIC-IDS** is near-saturated (~99.9% random split); cross-dataset transfer
  collapses. GNN cross-dataset work shows accuracy dropping to ~37–92% with
  thresholds needing recalibration.
- **GraphIDS** (NeurIPS 2025) reports 99.98% PR-AUC / 99.61% macro-F1 on
  NF-UNSW-NB15-v3, but this is a transformed NetFlow benchmark and should be
  treated as an upper bound, not an expectation.

### 4.2 Recommended THREAT models

| Role | Model | Why |
|---|---|---|
| Baseline | Logistic regression (existing) | interpretable, fast, sanity check |
| Strong baseline | Random Forest | robust on noisy honeypot data |
| Primary | **LightGBM** multiclass + binary | fast, handles imbalance, native categoricals |
| Alternative | **XGBoost** | strong, widely supported, good calibration with `hist` |
| Optional | CatBoost | best on small/noisy categorical data but heavier install |
| Clustering | HDBSCAN | unknown campaigns, no label count needed |
| Explainability | SHAP (TreeExplainer) + built-in gain | per-source reasons for analysts |

### 4.3 Recommended TRAFFIC models

| Role | Model | Notes |
|---|---|---|
| Baseline | RobustScaler + Isolation Forest | no labels, calibrated contamination |
| Online | `SGDOneClassSVM` | streaming-friendly; prior work reports ~98% class acc / ~3% FPR |
| Deep | MLP autoencoder (sklearn) or PyTorch AE | reconstruction error; Kitsune/KITNET-style |
| Optional | LOF / ECOD / HBOS (pyod) | ensemble diversity |
| Later | LightGBM source classifier | once >1 source exists |

**Important:** none of these produce ground-truth accuracy on the current traffic
log. Report score distributions, top-k review, and stability — not
precision/recall.

---

## 5. Evaluation protocol

1. **Temporal split** for THREAT: train on earliest ~70% of days, test on latest
   ~30%. Never random-split time-series alerts.
2. **Source-grouped split**: GroupKFold by source IP so the same actor never
   appears in train and test — prevents identity leakage.
3. **Leakage controls**:
   - drop or ablate features that encode the label (e.g. signature name → family
     is almost deterministic; test with and without);
   - de-duplicate near-identical source rows;
   - fit scalers/encoders on train only;
   - no target encoding without out-of-fold.
4. **Metrics**:
   - multiclass: **macro-F1** (primary), per-class precision/recall, confusion
     matrix;
   - binary serious: **PR-AUC** (primary under imbalance), ROC-AUC, F1 at chosen
     threshold;
   - triage: **precision@k / recall@k** and alert budget (e.g. top 100
     sources/day);
   - calibration: Brier score, ECE, reliability curve;
   - clustering: silhouette / Davies–Bouldin + manual campaign review.
5. **Baselines**: majority class, rule risk score, logistic regression. A model
   that does not beat these is not shipped.
6. **Stability**: bootstrap CIs, seed variance, and drift checks (PSI/KS) between
   time windows.

---

## 6. Hugging Face fine-tuned models — full shortlist

### 6.1 Tabular network intrusion models

| Model | Method | Training data | Reported metrics | License | Usability for Velma |
|---|---|---|---|---|---|
| `netgoat-ai/koda-nids` | XGBoost, 42 flow features | UNSW-NB15 | 89.54% acc, macro-F1 0.89 | MIT | Loadable `.json` + encoders; needs UNSW feature adapter; good **baseline/teacher** |
| `dhruvv1402/penumbra-nids` | 300-tree RF + benign-only novelty head | UNSW, NSL-KDD, CICIDS (Mon–Wed) | FPR-targeted registry champions | MIT | **Closest concept to Velma** (benign-only novelty); sklearn joblib |
| `Fazmaj/ModerTraen` (dup `doni24/modern_bert_trained_24`) | ModernBERT-base, CICFlowMeter rows serialized as `k=v` text | CIC-IDS collection | 97.01% acc, ROC-AUC 0.9948, 0.13% FA at threshold 0.99 | Apache-2.0 | Needs CICFlowMeter features; strong text-tabular bridge |
| `anguswwww/laya-multilingual-UNSW-NB15` | Laya 0.3B decision model (not generative) | UNSW-NB15, 42 features | card admits generalization "not established" | Apache-2.0 | Research checkpoint; heavy for marginal value |
| `lumicero/xids-multimodel` | PyTorch autoencoder + LightGBM binary + multiclass + T5 explainers | UNSW-NB15 | multi-stage pipeline | check repo | Architecturally useful reference; not directly reusable |
| `ha5eeb001/CyberHybridNet-anomaly-detector` | anomaly detector | UNSW-NB15 | unverified (page timed out) | unknown | Treat as unverified |

**Verdict:** no HF tabular model consumes PAN-OS session metadata. They expect
`sttl`, `synack`, `ct_dst_sport_ltm`, CICFlowMeter rates, etc. Direct deployment
would require a lossy feature adapter and would likely underperform a locally
trained LightGBM.

### 6.2 Log and honeypot text models

| Model | Method | Scope | Notes |
|---|---|---|---|
| `cisco-ai/lev-3b` | Granite-4.1-3B decision model | logs, anomaly + ATT&CK parent technique | F1 99.36% BGL, 88.33% Spirit, 88.20% Thunderbird; HDFS OOD 43.32%; Apache-2.0; needs GPU, Python 3.12 |
| `krishnas4415/log-anomaly-detection-models` | DANN/LoRA/Hybrid BERT + **XGBoost** | 7 anomaly classes, 16 log sources | Hybrid-BERT 92.8% macro-F1; XGBoost 88.5%; MIT |
| `JustinYuann/CSC4006-CyberSecAnnotation` | Llama-3.1-8B LoRA, 4-bit | honeypot Unix terminal logs → MITRE ATT&CK | closest to honeypot workflow; 8B, heavy |
| `viitheone/4thwall-waf-v2.1b` | DistilBERT multi-label | HTTP requests, 13 CAPEC classes | macro-F1 0.983, FPR 0.782%, 363k requests; Apache-2.0 |
| `khasinski/ai-bouncer` | Model2Vec ONNX (~33 MB) | HTTP request attack classifier | 92%+ acc, ~2 ms/request, MIT |
| `AungMoonLord/bert-log-anomaly-detection` | BERT binary | SQL transaction logs | synthetic data; narrow |
| `illimax/bgl-log-triage-bert` | BERT 4-class | BGL logs | honestly reports losing to TF-IDF + LR; useful negative result |
| `honicky/pythia-14m/70m-hdfs-logs` | tiny causal LM | HDFS sequence perplexity | 14M/70M, HDFS-only |
| `ZigZeug/LogLaye-LLaMA3.2B-...` | Llama QLoRA | HDFS logs | non-commercial license |
| `Dumi2025/log-anomaly-detection-model-roberta` | RoBERTa | unknown data | undocumented; avoid |

**Verdict:** useful if Velma ever ingests raw honeypot commands, HTTP URLs or log
lines. The current CSVs contain **session metadata and signature names only**, so
text models mostly cannot be applied directly.

### 6.3 Security text encoders (for embeddings, not flow)

- SecureBERT 2.0 (`cisco-ai/SecureBERT2.0-base` and NER/code variants) —
  ModernBERT-based cybersecurity encoder.
- SecureBERT / SecureBERT+ (`ehsanaghaei`), SecBERT (`jackaduma`), CySecBERT,
  CTI-BERT.
- Use only for signature text, HTTP request text or command text embeddings; not
  on numeric flow rows.

### 6.4 Hugging Face datasets worth using

| Dataset | Rows | Labels | Use |
|---|---|---|---|
| `pyToshka/network-intrusion-detection` | 29,545 | MITRE technique/tactic, maliciousness, 77 features | **Best external honeypot pretraining/transfer** |
| `pyToshka/attacks-daily` | 28,055 | 103 features, behavior + temporal | campaign/sequence features |
| `pyToshka/cyber-security-events` | 15,098 | 120 features, request/user-agent/commands | text + behavior |
| UNSW-NB15, CICIDS2017/2018, NSL-KDD, BoT-IoT, ToN-IoT | large | attack labels | benchmark/teacher only |

Caveat: `pyToshka` schema is closer to honeypot events than PAN-OS, but still not
identical; audit feature overlap before transfer.

---

## 7. Recommended feature engineering

### 7.1 THREAT source features (~40–60)

- **Volume:** total alerts, `log1p(alerts)`, alerts per active hour, max hourly
  burst, burst ratio (max/mean).
- **Severity:** counts and shares for 5 levels; capped severity weight (reuse
  `pan_threat.risk_score`); serious count (critical+high).
- **Diversity:** unique signatures, unique dports, unique apps, unique
  destinations; signature entropy, port entropy; top-signature share.
- **Family mix:** 7 proportions; dominant family one-hot; number of families
  touched.
- **Temporal:** first/last, span hours, active hours, night ratio, inter-alert
  mean/std/CV, regular-interval score (beacon-like).
- **Direction/app:** direction mix; app mix; sensitive-port ratio.
- **Text:** signature-name tokens/TF-IDF or hashed family keywords (ablate to
  prevent leakage).
- **Context:** country as categorical (train-only encoding) or dropped for
  portability.
- **Labels:** `primary_family` (7), `serious` (crit/high), `risk` tier,
  `rule_family`.

### 7.2 TRAFFIC session features (~30–40)

- **Raw:** bytes, elapsed, `bytes/elapsed`, dport/sport, proto, app, action, end
  reason, hour, day-of-week, `is_internal`/`is_common_port`/`is_sensitive_port`.
- **Frequency/rarity:** dport frequency, app frequency, destination frequency
  (from train window), port novelty flag.
- **Rolling:** sessions in prior 60 s/5 min/1 h, distinct ports in window,
  inter-arrival from previous session, source novelty.
- **Aggregate (per source when available):** sessions, uniq dports/dst, port
  entropy, fast-port count, peak rate, `pct_allow/rst/fin`, top-port share,
  active minutes, phases.
- **Normalisation:** `log1p` on heavy-tailed counts; RobustScaler for anomaly
  models; quantile/rank transform optional.

---

## 8. Proposed architecture

New orchestrator: **`tools/pan_ml_backend.py`**

```text
inputs:  analysis/threat.json (or raw threat CSV)
         analysis/events.json + research.json + behavior.json + ml_features.csv
outputs: analysis/ml_backend.json        # unified scores, metrics, reasons
         analysis/ML-BACKEND-REPORT.md
         analysis/ml_models/            # joblib/xgb files, encoders, schema
         analysis/ml_features_threat.parquet
         analysis/ml_features_traffic.parquet
```

CLI sketch:

```bash
tools/pan_ml_backend.py \
  --threat analysis/threat.json \
  --events analysis/events.json \
  --features analysis/ml_features.csv \
  --outdir analysis \
  --seed 2026
```

Design rules:

- **Deterministic**: fixed seed, sorted inputs, pinned versions.
- **Graceful degradation**: if `pandas`/`sklearn`/`xgboost` missing, print a clear
  skip and exit non-zero only under `--require-ml`; the rest of the pipeline
  still works.
- **No leakage**: temporal + GroupKFold; fit transforms on train only;
  label-ablation runs.
- **Weak-label banner** in `meta` and every report.
- **No real IPs** in committed output/report; aggregate only.
- Keep existing `ml_metrics.json` / `classification.json` untouched for backwards
  compatibility; add the new file alongside.

Proposed output contract for `ml_backend.json`:

```text
meta: generated, versions, rows, features, splits, caveats, seeds
threat:
  family: classes, macro_f1, per_class, confusion, roc_auc_ovr, pr_auc
  serious: pr_auc, roc_auc, f1, threshold, calibration{brier, ece}
  importance: global + per-class (gain, SHAP optional)
  scores: [{src, family, p_family, p_serious, risk_rank, reasons}]
  clusters: [{id, size, top_families, top_ports, sample_srcs(hashed)}]
traffic:
  anomaly: model, contamination, score_stats, top_k, stability
  fused: optional rule+anomaly score
```

Pipeline integration (after dependencies exist):

```bash
# add as optional step 6; skip cleanly if deps absent
"$PY" tools/pan_ml_backend.py --threat "$OUT/threat.json" ... || echo "[ml] skipped"
```

---

## 9. Phased implementation plan

| Phase | Deliverable | Exit criterion |
|---|---|---|
| **0. Environment** | `.venv` + pinned `requirements-ml.txt` (numpy, pandas, scikit-learn, xgboost, lightgbm, joblib, pyarrow; optional shap/hdbscan) | imports succeed; versions printed |
| **1. Profiling** | `--profile` mode: row counts, class balance, missingness, leakage audit | report generated for real THREAT + TRAFFIC |
| **2. Feature builders** | THREAT source features, TRAFFIC session features, parquet/CSV export | reproducible, schema-documented |
| **3. Eval harness** | temporal + GroupKFold splits, metrics, calibration, alert budget, baselines | LR/RF/LGBM/XGB compared on same splits |
| **4. THREAT models** | LightGBM primary + RF baseline + XGB comparison; HDBSCAN campaigns; SHAP/gain | macro-F1 and PR-AUC reported with CIs; beats baselines |
| **5. TRAFFIC models** | IsolationForest + OCSVM + AE; score fusion; top-k review pack | stable scores; no false precision claims |
| **6. Persistence + report** | `ml_models/`, `ml_backend.json`, `ML-BACKEND-REPORT.md` | outputs reproducible from CLI |
| **7. Pipeline + UI** | optional pipeline step; `/ml` page reads new JSON defensively | demo and real runs both work |
| **8. HF transfer (optional)** | adapt `penumbra-nids` / `koda-nids` as teachers; pretrain on `pyToshka` | measured vs local baseline; adopt only if better |
| **9. Monitoring** | PSI/KS drift, score distribution, retrain trigger | documented runbook |

---

## 10. Risks and mitigations

| Risk | Impact | Mitigation |
|---|---|---|
| Weak labels (rules → families) | Metrics measure rule agreement, not truth | label-ablation, human spot-check, honest caveats |
| Leakage (signature name ↔ family) | Inflated accuracy | train with/without signature text; report both |
| Extreme imbalance (94% info) | Minority classes ignored | class weights, macro-F1, per-class recall, threshold tuning |
| Single traffic source | No supervised traffic model | unsupervised only; label as "needs multi-source" |
| Domain shift from UNSW/CICIDS | HF models underperform | feature adapter + local retrain; use HF only as teacher |
| Nonstationarity | Scores drift | temporal splits, PSI/KS monitoring, rolling retrain |
| No payload | Cannot prove exploitation | keep hypothesis language; no malware claims |
| Package/network fragility | Install timeouts | pinned requirements, venv, graceful skip, offline wheel cache |
| GPU-heavy HF models | Not deployable on honeypot host | prefer sklearn/LightGBM; make HF optional |

---

## 11. Key conclusions

1. **Build the THREAT track first** — it is the only dataset with enough labelled
   examples (5,825 sources). LightGBM/XGBoost + RF baseline + HDBSCAN is the
   right stack.
2. **TRAFFIC must be unsupervised** until more sources exist. Isolation Forest +
   OCSVM + AE, evaluated by stability and analyst top-k review, not accuracy.
3. **No Hugging Face model is drop-in for PAN-OS.** The realistic HF uses are:
   `penumbra-nids`/`koda-nids` as baselines/teachers, `pyToshka` datasets for
   pretraining, and text models (WAF/log) only if raw URLs/commands are later
   ingested.
4. **Leakage control and temporal/source-grouped evaluation matter more than
   model choice.** UNSW 99% vs 84–89% is the whole story.
5. **Keep the stdlib web console working.** ML is an optional, additive pipeline
   step with a clean skip path.

---

## 12. Sources consulted

**HF tabular NIDS:** huggingface.co/netgoat-ai/koda-nids ·
huggingface.co/dhruvv1402/penumbra-nids · huggingface.co/Fazmaj/ModerTraen ·
huggingface.co/doni24/modern_bert_trained_24 ·
huggingface.co/anguswwww/laya-multilingual-UNSW-NB15 ·
huggingface.co/lumicero/xids-multimodel

**HF log/honeypot:** huggingface.co/cisco-ai/lev-3b ·
huggingface.co/krishnas4415/log-anomaly-detection-models ·
huggingface.co/JustinYuann/CSC4006-CyberSecAnnotation ·
huggingface.co/viitheone/4thwall-waf-v2.1b ·
huggingface.co/khasinski/ai-bouncer ·
huggingface.co/AungMoonLord/bert-log-anomaly-detection ·
huggingface.co/illimax/bgl-log-triage-bert ·
huggingface.co/honicky/pythia-14m-hdfs-logs ·
huggingface.co/ZigZeug/LogLaye-LLaMA3.2B-QLoRA-finetuned-HDFS-logs

**HF datasets:** huggingface.co/datasets/pyToshka/network-intrusion-detection ·
huggingface.co/datasets/pyToshka/attacks-daily ·
huggingface.co/datasets/pyToshka/cyber-security-events

**Papers / evidence:** nature.com/articles/s41598-026-72812-4 (RF honeypot, F1
84.3/85.9) · github.com/lorenzo9uerra/GraphIDS ·
github.com/Stinafoot/GNN-Based-Intrusion-Detection-Cross-Dataset-Evaluation ·
github.com/GoktugAtes04/Optimized-BERT-Intrusion-Detection-System ·
research.unsw.edu.au/projects/unsw-nb15-dataset

**Honeypot references:** github.com/aleenagibi/HoneyTrap ·
github.com/amibhai/Honeypot-Risk-Scoring-Model ·
link.springer.com/article/10.1007/s10207-026-01307-0 (Hive-AI)

**Security encoders:** github.com/cisco-ai-defense/securebert2 (SecureBERT 2.0),
SecureBERT/SecBERT/CySecBERT/CTI-BERT model families.
