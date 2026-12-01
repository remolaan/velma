#!/usr/bin/python3.12
"""Pure-Python ML on the PAN feature table + stage sequences.

Models
  1. binary detector      background vs attack (logistic regression, class weights)
  2. multi-class label    behaviour class (one-vs-rest logistic regression)
  3. Markov predictor     next attack stage from the current stage

Usage:
    pan_ml.py --features analysis/ml_features.csv \
              --sequences analysis/ml_sequences.jsonl \
              --out analysis/ml_metrics.json
"""
import argparse
import collections
import csv
import json
import math
import random

NUMERIC = [
    "sessions", "inbound", "bytes_per_session", "uniq_dports", "uniq_dst",
    "port_entropy", "fast_ports_60s", "max_rate_60s", "iat_mean", "iat_cv",
    "dur_mean", "dur_max", "pct_allow", "pct_rst_client", "pct_fin",
    "pct_aged", "pct_tcp", "pct_udp", "sensitive_ratio", "duration_min",
    "completed",
]
LOG_FEATURES = {"sessions", "bytes_per_session", "max_rate_60s", "iat_mean",
                "dur_mean", "dur_max", "duration_min"}


def sigmoid(z):
    if z < -60:
        return 0.0
    if z > 60:
        return 1.0
    return 1.0 / (1.0 + math.exp(-z))


def vectorize(rows):
    X = []
    for r in rows:
        v = []
        for k in NUMERIC:
            x = float(r.get(k) or 0)
            if k in LOG_FEATURES:
                x = math.log1p(max(0.0, x))
            v.append(x)
        X.append(v)
    return X


def standardize(X, mean=None, std=None):
    d = len(X[0])
    if mean is None:
        mean = [sum(row[j] for row in X) / len(X) for j in range(d)]
        std = []
        for j in range(d):
            var = sum((row[j] - mean[j]) ** 2 for row in X) / max(1, len(X) - 1)
            std.append(math.sqrt(var) or 1.0)
    return [[(row[j] - mean[j]) / std[j] for j in range(d)] for row in X], mean, std


def train_logistic(X, y, epochs=300, lr=0.08, l2=0.001):
    d = len(X[0])
    w = [0.0] * d
    b = 0.0
    n = len(X)
    order = list(range(n))
    rng = random.Random(42)
    for _ in range(epochs):
        rng.shuffle(order)
        for i in order:
            z = b + sum(w[j] * X[i][j] for j in range(d))
            p = sigmoid(z)
            err = p - y[i]
            for j in range(d):
                w[j] -= lr * (err * X[i][j] + l2 * w[j])
            b -= lr * err
    return w, b


def predict(w, b, x):
    return sigmoid(b + sum(w[j] * x[j] for j in range(len(x))))


def metrics_binary(y_true, y_pred):
    tp = sum(1 for a, b in zip(y_true, y_pred) if a == 1 and b == 1)
    fp = sum(1 for a, b in zip(y_true, y_pred) if a == 0 and b == 1)
    fn = sum(1 for a, b in zip(y_true, y_pred) if a == 1 and b == 0)
    tn = sum(1 for a, b in zip(y_true, y_pred) if a == 0 and b == 0)
    prec = tp / (tp + fp) if tp + fp else 0
    rec = tp / (tp + fn) if tp + fn else 0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0
    acc = (tp + tn) / max(1, len(y_true))
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": round(prec, 3), "recall": round(rec, 3),
            "f1": round(f1, 3), "accuracy": round(acc, 3)}


def stratified_split(rows, frac=0.3, seed=7):
    by = collections.defaultdict(list)
    for i, r in enumerate(rows):
        by[r["label"]].append(i)
    rng = random.Random(seed)
    test = []
    for label, idxs in by.items():
        idxs = idxs[:]
        rng.shuffle(idxs)
        k = max(1, int(len(idxs) * frac))
        test.extend(idxs[:k])
    test = set(test)
    train = [i for i in range(len(rows)) if i not in test]
    return train, sorted(test)


def multiclass(rows, Xs):
    classes = sorted({r["label"] for r in rows})
    models = {}
    for c in classes:
        y = [1 if r["label"] == c else 0 for r in rows]
        w, b = train_logistic(Xs, y, epochs=250, lr=0.05)
        models[c] = (w, b)

    preds = []
    for x in Xs:
        scores = {c: predict(w, b, x) for c, (w, b) in models.items()}
        preds.append(max(scores, key=scores.get))

    confusion = collections.Counter()
    for r, p in zip(rows, preds):
        confusion[(r["label"], p)] += 1

    per = {}
    for c in classes:
        tp = confusion[(c, c)]
        fp = sum(confusion[(o, c)] for o in classes if o != c)
        fn = sum(confusion[(c, o)] for o in classes if o != c)
        pr = tp / (tp + fp) if tp + fp else 0
        rc = tp / (tp + fn) if tp + fn else 0
        per[c] = {"support": sum(1 for r in rows if r["label"] == c),
                  "precision": round(pr, 3), "recall": round(rc, 3),
                  "f1": round(2 * pr * rc / (pr + rc), 3) if pr + rc else 0}
    acc = sum(1 for r, p in zip(rows, preds) if r["label"] == p) / max(1, len(rows))
    macro = sum(v["f1"] for v in per.values()) / max(1, len(per))
    class_weights = {}
    for c, (w, b) in models.items():
        top = sorted(zip(NUMERIC, w), key=lambda kv: -abs(kv[1]))[:5]
        class_weights[c] = [{"feature": k, "weight": round(v, 3)} for k, v in top]
    return {"accuracy": round(acc, 3), "macro_f1": round(macro, 3),
            "per_class": per, "top_weights": class_weights}


def markov(seq_rows):
    trans = collections.defaultdict(collections.Counter)
    for r in seq_rows:
        trans[r["stage"]][r["next_stage"]] += 1
    stages = sorted({r["stage"] for r in seq_rows} | {r["next_stage"] for r in seq_rows})
    table = {}
    for s in stages:
        total = sum(trans[s].values()) + len(stages)
        table[s] = {t: (trans[s][t] + 1) / total for t in stages}
    correct = 0
    for r in seq_rows:
        pred = max(table[r["stage"]], key=table[r["stage"]].get)
        if pred == r["next_stage"]:
            correct += 1
    return {"accuracy": round(correct / max(1, len(seq_rows)), 3),
            "samples": len(seq_rows),
            "transitions": {s: dict(c) for s, c in trans.items()}}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--features", required=True)
    ap.add_argument("--sequences", required=True)
    ap.add_argument("--out", default="analysis/ml_metrics.json")
    args = ap.parse_args()

    rows = list(csv.DictReader(open(args.features)))
    seqs = [json.loads(l) for l in open(args.sequences)]
    labels = {r["label"] for r in rows}
    if len(rows) < 2 or len(labels) < 2:
        result = {
            "rows": len(rows),
            "train": 0, "test": 0,
            "class_distribution": dict(collections.Counter(r["label"] for r in rows)),
            "binary_detector": {"tp": 0, "fp": 0, "fn": 0, "tn": 0,
                                "precision": 0, "recall": 0, "f1": 0, "accuracy": 0,
                                "note": "single-class dataset; detector not trained"},
            "multiclass": {"macro_f1": 0, "per_class": {},
                           "note": "single-class dataset; classifier not trained"},
            "markov_next_stage": markov(seqs),
            "top_weights": [],
            "caveat": "This export contains only one source / one behaviour class, "
                      "so binary and multi-class models cannot be trained or evaluated. "
                      "Markov next-stage counts still reflect the observed chain.",
        }
        with open(args.out, "w") as fh:
            json.dump(result, fh, indent=2)
        print("single-class export: wrote metrics stub ->", args.out)
        return

    train_idx, test_idx = stratified_split(rows, frac=0.3)
    X = vectorize(rows)
    X, mean, std = standardize(X)
    Xtr = [X[i] for i in train_idx]
    Xte = [X[i] for i in test_idx]

    # binary
    ytr = [0 if rows[i]["label"] == "background" else 1 for i in train_idx]
    yte = [0 if rows[i]["label"] == "background" else 1 for i in test_idx]
    w, b = train_logistic(Xtr, ytr, epochs=300, lr=0.1)
    pred = [1 if predict(w, b, x) >= 0.5 else 0 for x in Xte]
    binary = metrics_binary(yte, pred)

    # multiclass
    mc = multiclass(rows, X)

    # markov
    seqs = [json.loads(l) for l in open(args.sequences)]
    mk = markov(seqs)

    weights = sorted(zip(NUMERIC, w), key=lambda kv: -abs(kv[1]))[:10]

    # probability distribution on held-out test rows (10 bins)
    hist_attack = [0] * 10
    hist_background = [0] * 10
    for y, x in zip(yte, Xte):
        p = predict(w, b, x)
        idx = min(9, max(0, int(p * 10)))
        (hist_attack if y == 1 else hist_background)[idx] += 1

    # 2-D sample for a scatter plot: log1p(sessions) vs port entropy
    by_label = collections.defaultdict(list)
    for i, r in enumerate(rows):
        by_label[r["label"]].append(i)
    rng = random.Random(11)
    scatter = []
    per_class = max(20, 900 // max(1, len(by_label)))
    for lab, idxs in by_label.items():
        idxs = idxs[:]
        rng.shuffle(idxs)
        for i in idxs[:per_class]:
            raw = vectorize([rows[i]])[0]
            scatter.append({"x": round(raw[0], 3), "y": round(raw[5], 3),
                            "label": lab,
                            "p": round(predict(w, b, X[i]), 3)})
    scatter.sort(key=lambda d: d["p"])

    result = {
        "rows": len(rows),
        "train": len(train_idx), "test": len(test_idx),
        "class_distribution": dict(collections.Counter(r["label"] for r in rows)),
        "binary_detector": binary,
        "multiclass": mc,
        "markov_next_stage": mk,
        "top_weights": [{"feature": k, "weight": round(v, 3)} for k, v in weights],
        "coefficients": [
            {"feature": k, "weight": round(w[j], 3),
             "mean": round(mean[j], 4), "std": round(std[j], 4)}
            for j, k in enumerate(NUMERIC)
        ],
        "intercept": round(b, 4),
        "probability_histogram": {
            "bins": [round(i / 10, 1) for i in range(10)],
            "attack": hist_attack,
            "background": hist_background,
        },
        "scatter": scatter,
        "scatter_axes": {"x": "log1p(sessions)",
                         "y": "port_entropy"},
        "caveat": f"Labels are heuristic (weak supervision) across {len(rows):,} sources. "
                  "Classes are imbalanced (background dominates) and activity is concentrated "
                  "in a few bursts, so class metrics are indicative, not production-grade.",
    }
    with open(args.out, "w") as fh:
        json.dump(result, fh, indent=2)

    print(json.dumps({k: result[k] for k in
                      ("binary_detector", "markov_next_stage")}, indent=2))
    print("multiclass:", json.dumps(mc, indent=2))
    print("top weights:", weights)
    print("saved", args.out)


if __name__ == "__main__":
    main()
