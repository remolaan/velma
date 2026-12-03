# ML Source Classification

Generated: 2026-12-03T16:26:26
Rows: 30 · train 22 · test 8
Features: 28 · target classes: background, beacon, credential_or_flood, outbound_anomaly, scan_or_enum

> **Weak labels.** Targets are derived from the existing rule engine. They are useful for triage, not ground truth. Do not present these metrics as proof of compromise.

## Binary detector — attack vs background

- Precision: 100.0%
- Recall: 100.0%
- F1: 100.0%
- ROC-AUC: 1.000
- PR-AUC: 1.000

## Multi-class behaviour

- Accuracy: 100.0%
- Macro F1 (evaluated classes): 1.000
- Weighted F1: 1.000

| Class | Support | Precision | Recall | F1 |
|---|---:|---:|---:|---:|
| background | 6 | 1.000 | 1.000 | 1.000 |
| beacon | 1 | 1.000 | 1.000 | 1.000 |
| credential_or_flood | 1 | 1.000 | 1.000 | 1.000 |
| outbound_anomaly | 0 | 0.000 | 0.000 | 0.000 |
| scan_or_enum | 0 | 0.000 | 0.000 | 0.000 |

## Strongest binary signals

- `active_minutes` +1.084
- `phases_n` +0.948
- `sessions` +0.927
- `iat_mean` -0.890
- `iat_cv` -0.767
- `pct_tcp` -0.711
- `pct_udp` +0.711
- `bytes_per_session` +0.687
- `sensitive_ratio` -0.619
- `max_rate_60s` +0.555

