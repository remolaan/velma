#!/usr/bin/env bash
# Run the full research -> ML -> behaviour -> report pipeline for one PAN-OS export.
# Usage: tools/run_pipeline.sh exports/log.csv analysis [exports/threat.csv]
set -euo pipefail

CSV="${1:?usage: run_pipeline.sh <log.csv> [outdir] [threat.csv]}"
OUT="${2:-analysis}"
THREAT="${3:-}"
if [[ -n "${PYTHON:-}" ]]; then
  PY="$PYTHON"
elif command -v python3.12 >/dev/null 2>&1; then
  PY=python3.12
else
  PY=python3
fi

mkdir -p "$OUT"

echo "[1/8] deep analysis"
"$PY" tools/pan_research.py --csv "$CSV" --outdir "$OUT" --bin 300

echo "[2/8] ML training + evaluation"
"$PY" tools/pan_ml.py \
  --features "$OUT/ml_features.csv" \
  --sequences "$OUT/ml_sequences.jsonl" \
  --out "$OUT/ml_metrics.json"

echo "[3/8] behavioural case files"
"$PY" tools/pan_behavior.py \
  --events "$OUT/events.json" \
  --research "$OUT/research.json" \
  --outdir "$OUT"

echo "[4/8] supervised source classification"
"$PY" tools/pan_classify.py \
  --features "$OUT/ml_features.csv" \
  --behavior "$OUT/behavior.json" \
  --research "$OUT/research.json" \
  --outdir "$OUT"

echo "[5/8] weekly report"
"$PY" tools/pan_report.py \
  --research "$OUT/research.json" \
  --metrics "$OUT/ml_metrics.json" \
  --outdir "$OUT"

echo "[6/8] log correlation"
"$PY" tools/pan_correlate.py --csv "$CSV" --outdir "$OUT" ${THREAT:+--threat-csv "$THREAT"}

echo "[7/8] anomaly detection + model comparison"
"$PY" tools/pan_models.py --outdir "$OUT"

echo "[8/8] attack stories"
"$PY" tools/pan_story.py --csv "$CSV" --outdir "$OUT"

echo "done -> $OUT"
echo "start the UI with: $PY tools/velma_web.py --data $OUT"
