#!/usr/bin/env python3
"""Isolation Forest (unsupervised) and Random Forest vs logistic regression.

Standard library only. Output: <outdir>/models.json

Labels are the rule engine's weak labels, built from some of the same features,
so supervised scores measure agreement with the rules, not detection accuracy.
"""
import argparse
import json
import math
import os
import random
import statistics

import pan_classify as pc


def c_factor(n):
    """Average path length of an unsuccessful binary-tree search."""
    if n <= 1:
        return 0.0
    if n == 2:
        return 1.0
    return 2 * (math.log(n - 1) + 0.5772156649) - 2 * (n - 1) / n


def iso_tree(X, depth, limit, rng):
    if depth >= limit or len(X) <= 1:
        return len(X)
    spread = [j for j in range(len(X[0])) if min(r[j] for r in X) < max(r[j] for r in X)]
    if not spread:
        return len(X)
    j = rng.choice(spread)
    cut = rng.uniform(min(r[j] for r in X), max(r[j] for r in X))
    return (j, cut, iso_tree([r for r in X if r[j] < cut], depth + 1, limit, rng),
            iso_tree([r for r in X if r[j] >= cut], depth + 1, limit, rng))


def isolation_scores(X, trees=200, sample=256, seed=42):
    """0..1 per row; higher means easier to isolate, so more unusual."""
    if len(X) < 2:
        return [0.0] * len(X)
    rng = random.Random(seed)
    size = min(sample, len(X))
    limit = math.ceil(math.log2(size))
    forest = [iso_tree(rng.sample(X, size), 0, limit, rng) for _ in range(trees)]

    def path(node, x):
        depth = 0
        while isinstance(node, tuple):
            node = node[2] if x[node[0]] < node[1] else node[3]
            depth += 1
        return depth + c_factor(node)

    return [2 ** (-statistics.mean(path(t, x) for t in forest) / c_factor(size)) for x in X]


def gini(pos, n):
    p = pos / n
    return 2 * p * (1 - p)


def grow(X, y, idx, depth, rng, importance):
    n, pos = len(idx), sum(y[i] for i in idx)
    if depth >= 8 or n < 4 or pos in (0, n):
        return pos / n
    best = None
    for j in rng.sample(range(len(X[0])), max(1, int(math.sqrt(len(X[0]))))):
        order = sorted(idx, key=lambda i: X[i][j])
        left = 0
        for k in range(1, n):
            left += y[order[k - 1]]
            a, b = X[order[k - 1]][j], X[order[k]][j]
            if a == b:
                continue
            score = (k * gini(left, k) + (n - k) * gini(pos - left, n - k)) / n
            if best is None or score < best[0]:
                best = (score, j, (a + b) / 2)
    if best is None:
        return pos / n
    score, j, cut = best
    importance[j] += n * max(gini(pos, n) - score, 0)
    return (j, cut,
            grow(X, y, [i for i in idx if X[i][j] <= cut], depth + 1, rng, importance),
            grow(X, y, [i for i in idx if X[i][j] > cut], depth + 1, rng, importance))


def forest_fit(X, y, trees=60, seed=42):
    rng = random.Random(seed)
    importance = [0.0] * len(X[0])
    by_class = [[i for i, v in enumerate(y) if v == c] for c in (0, 1)]
    per = max(len(g) for g in by_class)
    forest = []
    for _ in range(trees):
        # Balanced bootstrap so a rare class is not drowned out.
        idx = [rng.choice(g) for g in by_class if g for _ in range(min(per, 2000))]
        forest.append(grow(X, y, idx, 0, rng, importance))
    return forest, importance


def forest_predict(forest, x):
    total = 0.0
    for node in forest:
        while isinstance(node, tuple):
            node = node[2] if x[node[0]] <= node[1] else node[3]
        total += node
    return total / len(forest)


def folds(y, k, seed=7):
    rng = random.Random(seed)
    out = [0] * len(y)
    for c in (0, 1):
        idx = [i for i, v in enumerate(y) if v == c]
        rng.shuffle(idx)
        for n, i in enumerate(idx):
            out[i] = n % k
    return out


def cross_validate(rows, y, k):
    """Every source is predicted once by a model that never saw it."""
    assign = folds(y, k)
    probs = {"random_forest": [0.0] * len(y), "logistic": [0.0] * len(y)}
    for f in range(k):
        train = [i for i in range(len(y)) if assign[i] != f]
        test = [i for i in range(len(y)) if assign[i] == f]
        X, _, _ = pc.standardize([rows[i] for i in train], rows)
        Xt, yt = [X[i] for i in train], [y[i] for i in train]
        forest, _ = forest_fit(Xt, yt)
        w, b = pc.train_logistic(Xt, yt, pc.class_weight(yt, 1), epochs=150)
        for i in test:
            probs["random_forest"][i] = forest_predict(forest, X[i])
            probs["logistic"][i] = pc.predict(w, b, X[i])
    out = {}
    for name, p in probs.items():
        m = pc.metrics_binary(y, p)
        out[name] = {key: m[key] for key in ("precision", "recall", "f1", "tp", "fp", "fn", "tn")}
        out[name]["roc_auc"] = round(pc.auc_roc(y, p), 3)
    return out


def run(rows):
    X, _, _ = pc.standardize(rows, rows)
    y = [0 if r["target"] == "background" else 1 for r in rows]
    scores = isolation_scores(X)
    ranked = sorted(range(len(rows)), key=lambda i: -scores[i])
    anomalies = []
    for i in ranked[:20]:
        odd = sorted(range(len(pc.FEATURES)), key=lambda j: -abs(X[i][j]))[:3]
        anomalies.append({
            "src": rows[i]["src"], "score": round(scores[i], 3),
            "rule_label": rows[i]["label_raw"],
            "unusual": [f"{pc.FEATURE_LABELS[pc.FEATURES[j]]} "
                        f"{'high' if X[i][j] > 0 else 'low'}" for j in odd]})
    out = {"meta": {"sources": len(rows), "positives": sum(y)},
           "anomalies": anomalies, "comparison": None, "importance": []}
    k = min(5, sum(y), len(y) - sum(y))
    if k >= 2:
        out["meta"]["folds"] = k
        out["comparison"] = cross_validate(rows, y, k)
        _, imp = forest_fit(X, y)
        total = sum(imp) or 1
        out["importance"] = [[pc.FEATURE_LABELS[pc.FEATURES[j]], round(imp[j] / total, 3)]
                             for j in sorted(range(len(imp)), key=lambda j: -imp[j])[:10]]
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--outdir", default="analysis")
    args = ap.parse_args()
    path = lambda n: os.path.join(args.outdir, n)
    rows = pc.load_rows(path("ml_features.csv"), path("behavior.json"), path("research.json"))
    result = run(rows)
    with open(path("models.json"), "w") as fh:
        json.dump(result, fh, indent=1)
    print("models:", result["meta"], result["comparison"])


if __name__ == "__main__":
    main()
