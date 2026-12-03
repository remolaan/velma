#!/usr/bin/python3.12
"""Supervised source-behaviour classification for the Velma/CSOC dashboard.

Inputs
    analysis/ml_features.csv   one row per traffic source
    analysis/behavior.json     case features + verdicts
    analysis/research.json     extra per-source features
    analysis/threat.json       optional threat evidence for explanation

Output
    analysis/classification.json
    analysis/CLASSIFICATION-REPORT.md

The model is deliberately conservative: labels are weak (derived from the
existing rule engine), so metrics are triage evidence, not ground truth.
"""
import argparse
import collections
import csv
import datetime
import json
import math
import os
import random

# Feature order is part of the data contract.
FEATURES = [
    "sessions", "inbound", "bytes_per_session", "uniq_dports", "uniq_dst",
    "port_entropy", "fast_ports_60s", "max_rate_60s", "iat_mean", "iat_cv",
    "dur_mean", "dur_max", "pct_allow", "pct_rst_client", "pct_fin",
    "pct_aged", "pct_tcp", "pct_udp", "sensitive_ratio", "duration_min",
    "completed", "top_share", "app_share", "zero_pct", "peak_sec",
    "active_minutes", "phases_n", "sequential",
]
LOG_FEATURES = {
    "sessions", "inbound", "bytes_per_session", "uniq_dports", "uniq_dst",
    "fast_ports_60s", "max_rate_60s", "iat_mean", "dur_mean", "dur_max",
    "duration_min", "completed", "peak_sec", "active_minutes",
}
FEATURE_LABELS = {
    "sessions": "sessions",
    "inbound": "inbound sessions",
    "bytes_per_session": "bytes per session",
    "uniq_dports": "distinct destination ports",
    "uniq_dst": "distinct destinations",
    "port_entropy": "port entropy",
    "fast_ports_60s": "ports touched in 60 s",
    "max_rate_60s": "peak sessions in 60 s",
    "iat_mean": "mean inter-arrival time",
    "iat_cv": "inter-arrival CV",
    "dur_mean": "mean session duration",
    "dur_max": "max session duration",
    "pct_allow": "allowed-session share",
    "pct_rst_client": "client-reset share",
    "pct_fin": "clean-finish share",
    "pct_aged": "aged-out share",
    "pct_tcp": "TCP share",
    "pct_udp": "UDP share",
    "sensitive_ratio": "sensitive-port share",
    "duration_min": "activity span (minutes)",
    "completed": "completed sessions",
    "top_share": "top-port share",
    "app_share": "top-App-ID share",
    "zero_pct": "zero-byte session share",
    "peak_sec": "peak sessions/second",
    "active_minutes": "active minutes",
    "phases_n": "activity phases",
    "sequential": "sequential-port score",
}
# Merge very small rule labels into stable model targets.
TARGET = {
    "port_scan": "scan_or_enum",
    "enumeration": "scan_or_enum",
    "credential_attack": "credential_or_flood",
    "flood": "credential_or_flood",
    "beacon": "beacon",
    "outbound_anomaly": "outbound_anomaly",
    "background": "background",
}


def as_float(v, default=0.0):
    try:
        return float(v)
    except (TypeError, ValueError):
        return default


def sigmoid(z):
    if z < -60:
        return 0.0
    if z > 60:
        return 1.0
    return 1.0 / (1.0 + math.exp(-z))


def load_rows(features_csv, behavior_json, research_json):
    cases = {}
    try:
        B = json.load(open(behavior_json))
        for c in B.get("cases", []):
            cases[c["src"]] = c
    except Exception:
        pass
    dossiers = {}
    try:
        R = json.load(open(research_json))
        for d in R.get("dossiers", []):
            dossiers[d["src"]] = d
    except Exception:
        pass

    rows = []
    with open(features_csv, newline="") as fh:
        for raw in csv.DictReader(fh):
            row = {k: raw.get(k, "") for k in raw}
            for k in FEATURES:
                row[k] = as_float(row.get(k))
            c = cases.get(row["src"], {})
            f = c.get("features") or {}
            # Add the richer case-level features when available.
            for k in ("top_share", "app_share", "zero_pct", "peak_sec",
                      "active_minutes", "phases_n", "sequential"):
                if k in f and f[k] is not None:
                    row[k] = as_float(f[k])
            d = dossiers.get(row["src"], {})
            if row["top_share"] == 0 and d.get("top_port_sessions") is not None:
                n = row["sessions"] or 0
                row["top_share"] = round(as_float(d["top_port_sessions"]) / n * 100, 1) if n else 0
            if row["app_share"] == 0 and d.get("top_apps"):
                n = row["sessions"] or 0
                if n:
                    row["app_share"] = round(as_float(d["top_apps"][0][1]) / n * 100, 1)
            row["label_raw"] = raw.get("label", "") or "background"
            row["target"] = TARGET.get(row["label_raw"], "background")
            row["risk"] = as_float(raw.get("risk"))
            row["verdict"] = c.get("verdict", "")
            row["confidence"] = c.get("confidence", "")
            row["automation_score"] = c.get("automation_score", 0)
            row["country"] = c.get("country", "")
            row["first_seen"] = raw.get("first_seen", "")
            rows.append(row)
    return rows


def standardize(train_rows, all_rows):
    means, stds = [], []
    for k in FEATURES:
        vals = []
        for r in train_rows:
            x = r[k]
            if k in LOG_FEATURES:
                x = math.log1p(max(0.0, x))
            vals.append(x)
        mean = sum(vals) / len(vals) if vals else 0.0
        var = sum((v - mean) ** 2 for v in vals) / max(1, len(vals) - 1)
        std = math.sqrt(var) or 1.0
        means.append(mean)
        stds.append(std)
    X = []
    for r in all_rows:
        v = []
        for j, k in enumerate(FEATURES):
            x = r[k]
            if k in LOG_FEATURES:
                x = math.log1p(max(0.0, x))
            v.append((x - means[j]) / stds[j])
        X.append(v)
    return X, means, stds


def stratified_split(rows, frac=0.30, seed=7):
    by = collections.defaultdict(list)
    for i, r in enumerate(rows):
        by[r["target"]].append(i)
    rng = random.Random(seed)
    test = set()
    for label, idxs in by.items():
        idxs = idxs[:]
        rng.shuffle(idxs)
        if len(idxs) < 2:
            continue
        k = int(len(idxs) * frac)
        k = min(max(1, k), len(idxs) - 1)
        test.update(idxs[:k])
    train = [i for i in range(len(rows)) if i not in test]
    return train, sorted(test)


def train_logistic(X, y, sample_weight=None, epochs=420, lr=0.06, l2=0.002, seed=42):
    n = len(X)
    d = len(X[0])
    w = [0.0] * d
    b = 0.0
    sw = sample_weight or [1.0] * n
    order = list(range(n))
    rng = random.Random(seed)
    for _ in range(epochs):
        rng.shuffle(order)
        for i in order:
            z = b + sum(w[j] * X[i][j] for j in range(d))
            p = sigmoid(z)
            err = (p - y[i]) * sw[i]
            for j in range(d):
                w[j] -= lr * (err * X[i][j] + l2 * w[j])
            b -= lr * err
    return w, b


def predict(w, b, x):
    return sigmoid(b + sum(w[j] * x[j] for j in range(len(x))))


def class_weight(y, c):
    n = len(y)
    pos = sum(1 for v in y if v == c)
    neg = n - pos
    if pos == 0 or neg == 0:
        return [1.0] * n
    return [(n / (2.0 * pos)) if v == c else (n / (2.0 * neg)) for v in y]


def metrics_binary(y, p, threshold=0.5):
    pred = [1 if v >= threshold else 0 for v in p]
    tp = sum(1 for a, b in zip(y, pred) if a == 1 and b == 1)
    fp = sum(1 for a, b in zip(y, pred) if a == 0 and b == 1)
    fn = sum(1 for a, b in zip(y, pred) if a == 1 and b == 0)
    tn = sum(1 for a, b in zip(y, pred) if a == 0 and b == 0)
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    acc = (tp + tn) / max(1, len(y))
    bal = 0.5 * ((tp / (tp + fn)) if tp + fn else 0) + \
        0.5 * ((tn / (tn + fp)) if tn + fp else 0)
    return {
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": round(prec, 3), "recall": round(rec, 3),
        "f1": round(f1, 3), "accuracy": round(acc, 3),
        "balanced_accuracy": round(bal, 3),
        "threshold": threshold,
    }


def auc_roc(y, p):
    pairs = sorted(zip(p, y), key=lambda x: x[0])
    # Rank-based AUC, ties receive average ranks.
    ranks = {}
    i = 0
    while i < len(pairs):
        j = i + 1
        while j < len(pairs) and pairs[j][0] == pairs[i][0]:
            j += 1
        rank = (i + 1 + j) / 2.0
        for k in range(i, j):
            ranks[k] = rank
        i = j
    pos = [ranks[k] for k, (_, label) in enumerate(pairs) if label == 1]
    neg_n = sum(1 for _, label in pairs if label == 0)
    if not pos or not neg_n:
        return 0.0
    return round((sum(pos) - len(pos) * (len(pos) + 1) / 2.0) / (len(pos) * neg_n), 3)


def auc_pr(y, p):
    pairs = sorted(zip(p, y), key=lambda x: -x[0])
    total_pos = sum(y)
    if not total_pos:
        return 0.0
    tp = 0
    fp = 0
    prev_rec = 0.0
    area = 0.0
    for _, label in pairs:
        if label:
            tp += 1
        else:
            fp += 1
        rec = tp / total_pos
        prec = tp / (tp + fp) if tp + fp else 0.0
        area += (rec - prev_rec) * prec
        prev_rec = rec
    return round(area, 3)


def multiclass(rows, X, train_idx, test_idx):
    classes = sorted({rows[i]["target"] for i in range(len(rows))})
    models = {}
    for c in classes:
        y = [1 if rows[i]["target"] == c else 0 for i in range(len(rows))]
        sw = class_weight([y[i] for i in train_idx], 1)
        w, b = train_logistic([X[i] for i in train_idx],
                              [y[i] for i in train_idx],
                              sample_weight=sw, epochs=300, lr=0.05)
        models[c] = (w, b)

    def probs(i):
        raw = {c: predict(w, b, X[i]) for c, (w, b) in models.items()}
        s = sum(raw.values()) or 1.0
        return {c: v / s for c, v in raw.items()}

    preds = {}
    for i in range(len(rows)):
        probs_i = probs(i)
        preds[i] = max(probs_i, key=probs_i.get)
    confusion = collections.Counter()
    for i in test_idx:
        confusion[(rows[i]["target"], preds[i])] += 1
    per = {}
    for c in classes:
        support = sum(1 for i in test_idx if rows[i]["target"] == c)
        tp = confusion[(c, c)]
        fp = sum(confusion[(o, c)] for o in classes if o != c)
        fn = sum(confusion[(c, o)] for o in classes if o != c)
        prec = tp / (tp + fp) if tp + fp else 0.0
        rec = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
        per[c] = {"support": support, "precision": round(prec, 3),
                  "recall": round(rec, 3), "f1": round(f1, 3)}
    acc = sum(1 for i in test_idx if preds[i] == rows[i]["target"]) / max(1, len(test_idx))
    evaluated = [v for v in per.values() if v["support"] > 0]
    macro = sum(v["f1"] for v in evaluated) / max(1, len(evaluated))
    weighted = sum(v["f1"] * v["support"] for v in per.values()) / max(1, sum(v["support"] for v in per.values()))
    return {
        "classes": classes,
        "accuracy": round(acc, 3),
        "macro_f1": round(macro, 3),
        "evaluated_classes": len(evaluated),
        "weighted_f1": round(weighted, 3),
        "per_class": per,
        "confusion": {f"{a}|{b}": n for (a, b), n in confusion.items()},
    }, models, preds


def reasons_for(row, x, w, b, names, limit=5):
    contrib = []
    for j, name in enumerate(names):
        v = w[j] * x[j]
        contrib.append((name, v, row[name], w[j]))
    contrib.sort(key=lambda z: -abs(z[1]))
    out = []
    for name, c, raw, weight in contrib[:limit]:
        out.append({
            "feature": name,
            "label": FEATURE_LABELS.get(name, name),
            "value": round(raw, 2),
            "weight": round(weight, 3),
            "contribution": round(c, 3),
            "direction": "raises" if c >= 0 else "lowers",
        })
    return out


def hist(p, bins=10):
    out = [0] * bins
    for v in p:
        out[min(bins - 1, max(0, int(v * bins)))] += 1
    return out


def load_threat_map(threat_json):
    if not threat_json or not os.path.exists(threat_json):
        return {}
    T = json.load(open(threat_json))
    return {s["src"]: s for s in T.get("sources", [])}


def write_report(path, meta, binary, multi, importance):
    L = []
    L.append("# ML Source Classification")
    L.append("")
    L.append(f"Generated: {meta['generated']}")
    L.append(f"Rows: {meta['rows']:,} · train {meta['train']:,} · test {meta['test']:,}")
    L.append(f"Features: {len(meta['features'])} · target classes: {', '.join(meta['classes'])}")
    L.append("")
    L.append("> **Weak labels.** Targets are derived from the existing rule engine. "
             "They are useful for triage, not ground truth. Do not present these "
             "metrics as proof of compromise.")
    L.append("")
    L.append("## Binary detector — attack vs background")
    L.append("")
    L.append(f"- Precision: {binary['precision']:.1%}")
    L.append(f"- Recall: {binary['recall']:.1%}")
    L.append(f"- F1: {binary['f1']:.1%}")
    L.append(f"- ROC-AUC: {binary['roc_auc']:.3f}")
    L.append(f"- PR-AUC: {binary['pr_auc']:.3f}")
    L.append("")
    L.append("## Multi-class behaviour")
    L.append("")
    L.append(f"- Accuracy: {multi['accuracy']:.1%}")
    L.append(f"- Macro F1 (evaluated classes): {multi['macro_f1']:.3f}")
    L.append(f"- Weighted F1: {multi['weighted_f1']:.3f}")
    L.append("")
    L.append("| Class | Support | Precision | Recall | F1 |")
    L.append("|---|---:|---:|---:|---:|")
    for c, m in multi["per_class"].items():
        L.append(f"| {c} | {m['support']} | {m['precision']:.3f} | "
                 f"{m['recall']:.3f} | {m['f1']:.3f} |")
    L.append("")
    L.append("## Strongest binary signals")
    L.append("")
    for x in importance[:10]:
        L.append(f"- `{x['feature']}` {x['weight']:+.3f}")
    L.append("")
    with open(path, "w") as fh:
        fh.write("\n".join(L) + "\n")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--features", default="analysis/ml_features.csv")
    ap.add_argument("--behavior", default="analysis/behavior.json")
    ap.add_argument("--research", default="analysis/research.json")
    ap.add_argument("--threat", default="analysis/threat.json")
    ap.add_argument("--outdir", default="analysis")
    args = ap.parse_args()

    rows = load_rows(args.features, args.behavior, args.research)
    if len(rows) < 10:
        raise SystemExit("not enough rows to train")
    train_idx, test_idx = stratified_split(rows, frac=0.30)
    X, means, stds = standardize([rows[i] for i in train_idx], rows)

    # binary
    y = [0 if r["target"] == "background" else 1 for r in rows]
    sw = class_weight([y[i] for i in train_idx], 1)
    wb, bb = train_logistic([X[i] for i in train_idx],
                            [y[i] for i in train_idx],
                            sample_weight=sw, epochs=420, lr=0.06)
    p_all = [predict(wb, bb, x) for x in X]
    p_test = [p_all[i] for i in test_idx]
    y_test = [y[i] for i in test_idx]
    binary = metrics_binary(y_test, p_test)
    binary["roc_auc"] = auc_roc(y_test, p_test)
    binary["pr_auc"] = auc_pr(y_test, p_test)
    binary["confusion"] = {
        "tp": binary["tp"], "fp": binary["fp"],
        "fn": binary["fn"], "tn": binary["tn"],
    }
    binary["probability_histogram"] = {
        "bins": [round(i / 10, 1) for i in range(10)],
        "attack": hist([p_all[i] for i in test_idx if y[i] == 1]),
        "background": hist([p_all[i] for i in test_idx if y[i] == 0]),
    }

    # multiclass
    multi, models, class_pred = multiclass(rows, X, train_idx, test_idx)
    classes = multi["classes"]
    p_class = {}
    for i in range(len(rows)):
        raw = {c: predict(w, b, X[i]) for c, (w, b) in models.items()}
        s = sum(raw.values()) or 1.0
        p_class[i] = {c: round(v / s, 4) for c, v in raw.items()}

    # global feature weights
    importance = [{"feature": k, "weight": round(wb[j], 3)}
                  for j, k in enumerate(FEATURES)]
    importance.sort(key=lambda x: -abs(x["weight"]))
    class_importance = {}
    for c, (w, b) in models.items():
        vals = [{"feature": k, "weight": round(w[j], 3)}
                for j, k in enumerate(FEATURES)]
        vals.sort(key=lambda x: -abs(x["weight"]))
        class_importance[c] = vals[:8]

    threat = load_threat_map(args.threat)
    preds = []
    for i, r in enumerate(rows):
        predicted = class_pred[i]
        probs = p_class[i]
        tw = threat.get(r["src"], {})
        preds.append({
            "src": r["src"],
            "country": r["country"],
            "first_seen": r["first_seen"],
            "rule_label": r["label_raw"],
            "rule_verdict": r["verdict"],
            "risk": r["risk"],
            "target": r["target"],
            "actual": r["target"],
            "split": "test" if i in set(test_idx) else "train",
            "predicted": predicted,
            "p_attack": round(p_all[i], 4),
            "p_class": probs,
            "confidence": "high" if (max(probs.values()) >= 0.75 and
                                     (p_all[i] >= 0.7 or predicted == "background"))
                          else ("medium" if max(probs.values()) >= 0.55 else "low"),
            "reasons": reasons_for(r, X[i], models[predicted][0], models[predicted][1],
                                   FEATURES, 5),
            "sessions": r["sessions"],
            "uniq_dports": r["uniq_dports"],
            "threat_alerts": tw.get("alerts", 0),
            "threat_critical": tw.get("critical", 0),
            "threat_high": tw.get("high", 0),
            "threat_top_signature": (tw.get("signatures") or [["", 0]])[0][0],
        })
    preds.sort(key=lambda p: (-p["p_attack"], -p["risk"]))
    for j, p in enumerate(preds):
        p["rank"] = j + 1

    meta = {
        "generated": datetime.datetime.now().isoformat(timespec="seconds"),
        "source": args.features,
        "rows": len(rows),
        "train": len(train_idx),
        "test": len(test_idx),
        "features": FEATURES,
        "feature_labels": FEATURE_LABELS,
        "classes": classes,
        "target_map": TARGET,
        "model": "class-weighted logistic regression (one-vs-rest)",
        "split": "stratified source-disjoint 70/30; train and test sources do not overlap",
        "caveat": "Labels are rule-derived weak supervision. Metrics measure how well "
                  "the model reproduces the rule taxonomy, not how well it detects "
                  "unknown attacks. Treat predictions as triage evidence.",
    }
    out = {
        "meta": meta,
        "binary": binary,
        "multiclass": multi,
        "feature_importance": importance,
        "class_importance": class_importance,
        "predictions": preds,
    }
    os.makedirs(args.outdir, exist_ok=True)
    with open(os.path.join(args.outdir, "classification.json"), "w") as fh:
        json.dump(out, fh, separators=(",", ":"))
    write_report(os.path.join(args.outdir, "CLASSIFICATION-REPORT.md"),
                 meta, binary, multi, importance)
    print(f"rows={len(rows):,} train={len(train_idx):,} test={len(test_idx):,}")
    print("binary", {k: binary[k] for k in ("precision", "recall", "f1",
                                            "roc_auc", "pr_auc")})
    print("multiclass", {k: multi[k] for k in ("accuracy", "macro_f1", "weighted_f1")})
    print("wrote", os.path.join(args.outdir, "classification.json"))


if __name__ == "__main__":
    main()
