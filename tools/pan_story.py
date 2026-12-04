#!/usr/bin/env python3
"""Per-source attack story: first request to last, ranges, likely motive, ML kind.

Output: <outdir>/story.json. Motive is an inference from metadata, never a fact.
"""
import argparse
import collections
import csv
import ipaddress
import json
import os

import pan_classify as pcl
import pan_correlate as pco
import pan_models as pm

LOGIN = {"21": "FTP", "22": "SSH", "23": "Telnet", "445": "SMB", "1433": "MSSQL",
         "3306": "MySQL", "3389": "RDP", "5432": "PostgreSQL", "5900": "VNC"}
MAX_POINTS = 1500


def port_ranges(ports):
    """{1,2,3,7} -> ['1-3', '7']"""
    nums = sorted({int(p) for p in ports if p.isdigit() and int(p)})
    out = []
    for n in nums:
        if out and n == out[-1][1] + 1:
            out[-1][1] = n
        else:
            out.append([n, n])
    return [str(a) if a == b else f"{a}-{b}" for a, b in out]


def activity(row, scanning):
    port = row["dport"]
    if row["szone"] and row["szone"] != "INTERNET":
        return "outbound"
    if scanning:
        return "scan"
    if port in LOGIN:
        return "login"
    if port == "5060":
        return "voip"
    if port in pco.WEB_PORTS or port == "64297":
        return "web"
    return "probe"


def chapters(rows, gap=240):
    """Consecutive sessions of the same activity, split on long silences."""
    ports = collections.defaultdict(set)
    for r in rows:
        ports[r["t"] // 60].add(r["dport"])
    out = []
    for r in rows:
        kind = activity(r, len(ports[r["t"] // 60]) >= 10)
        last = out[-1] if out else None
        if not last or last["kind"] != kind or r["t"] - last["end"] > gap:
            out.append({"kind": kind, "start": r["t"], "end": r["end"], "n": 0,
                        "ports": collections.Counter()})
            last = out[-1]
        last["end"] = max(last["end"], r["end"])
        last["n"] += 1
        last["ports"][r["dport"]] += 1
    return [{"kind": c["kind"], "start": c["start"], "end": c["end"], "sessions": c["n"],
             "ports": [p for p, _ in c["ports"].most_common(5)]} for c in out]


def motive(rows, categories, label):
    """Strongest evidence first. Returns (motive, evidence, confidence)."""
    ports = collections.Counter(r["dport"] for r in rows)
    top, n = ports.most_common(1)[0]
    if "malware" in categories:
        return "Deliver malware", "THREAT log file verdict", "medium"
    if "webexploit" in categories:
        return "Exploit a web application", "THREAT log exploit signature", "medium"
    if "c2" in categories:
        return "Remote control of a host", "C2 beacon pattern or alert", "medium"
    if top in LOGIN and n >= 50:
        return (f"Get in by guessing {LOGIN[top]} logins",
                f"{n} sessions to port {top}", "medium")
    if "ddos" in categories or "appflood" in categories or label == "flood":
        return "Disrupt or abuse a service", f"{n} sessions to port {top}", "low"
    if "recon" in categories or len(ports) >= 20:
        return "Find open services to attack later", f"{len(ports)} ports tried", "medium"
    if "64297" in ports:
        return "Reach the management console", f"{ports['64297']} sessions to 64297", "low"
    if label == "beacon":
        return "Automated repeat check-ins", "regular timing", "low"
    return "Unclear", "not enough evidence", "low"


def reliable(q):
    """Only name a type that has enough examples and held up on unseen sources."""
    return q["tested"] and q["examples"] >= 3 and min(q["precision"], q["recall"]) >= 0.6


def ml_kinds(features):
    """One Random Forest per rule class. Probabilities come from held-out folds."""
    rows = features
    classes = sorted({r["target"] for r in rows})
    probs = [dict() for _ in rows]
    quality = {}
    for cls in classes:
        y = [int(r["target"] == cls) for r in rows]
        k = min(5, sum(y), len(y) - sum(y))
        if k < 2:
            quality[cls] = {"examples": sum(y), "tested": False}
            continue
        fold = pm.folds(y, k)
        for f in range(k):
            train = [i for i in range(len(rows)) if fold[i] != f]
            X, _, _ = pcl.standardize([rows[i] for i in train], rows)
            forest, _ = pm.forest_fit([X[i] for i in train], [y[i] for i in train])
            for i in range(len(rows)):
                if fold[i] == f:
                    probs[i][cls] = pm.forest_predict(forest, X[i])
        m = pcl.metrics_binary(y, [p.get(cls, 0) for p in probs])
        quality[cls] = {"examples": sum(y), "tested": True, "precision": m["precision"],
                        "recall": m["recall"]}
    out = {}
    for r, p in zip(rows, probs):
        best = max(p, key=p.get) if p else None
        sure = best is not None and p[best] >= 0.5 and reliable(quality[best])
        out[r["src"]] = {"kind": best if sure else "unsure",
                         "p": round(p[best], 2) if sure else 0}
    return out, quality


def build(traffic, correlation, features):
    X, _, _ = pcl.standardize(features, features)
    odd = {r["src"]: s for r, s in zip(features, pm.isolation_scores(X))}
    kinds, quality = ml_kinds(features)
    labels = {r["src"]: r["label_raw"] for r in features}
    cats = collections.defaultdict(set)
    for f in correlation["findings"]:
        cats[f["src"]].add(f["category"])
    by_src = collections.defaultdict(list)
    for r in traffic:
        by_src[r["src"]].append(r)
    stories, nets = {}, collections.defaultdict(list)
    for src, rows in by_src.items():
        why, evidence, confidence = motive(rows, cats[src], labels.get(src, ""))
        step = max(1, -(-len(rows) // MAX_POINTS))
        ports = {r["dport"] for r in rows}
        ranges = port_ranges(ports)
        stories[src] = {
            "first": rows[0]["t"], "last": max(r["end"] for r in rows),
            "sessions": len(rows), "targets": len({r["dst"] for r in rows}),
            "ports": len(ports), "port_ranges": ranges[:40], "range_count": len(ranges),
            "motive": why, "evidence": evidence, "confidence": confidence,
            "categories": sorted(cats[src]), "chapters": chapters(rows),
            "ml": kinds.get(src, {"kind": "unsure", "p": 0}),
            "unusual": round(odd.get(src, 0), 2),
            "ended": rows[-1].get("end_reason") or "no more sessions",
            "points": [[r["t"], int(r["dport"] or 0), r["bytes"]] for r in rows[::step]],
        }
        try:
            ip = ipaddress.ip_address(src)
            nets[str(ipaddress.ip_network(f"{src}/{24 if ip.version == 4 else 64}",
                                          strict=False))].append(src)
        except ValueError:
            pass
    ranges = [{"network": n, "sources": sorted(s),
               "sessions": sum(stories[x]["sessions"] for x in s),
               "motives": sorted({stories[x]["motive"] for x in s})}
              for n, s in nets.items() if len(s) >= 3]
    ranges.sort(key=lambda r: -r["sessions"])
    return {"sources": stories, "ip_ranges": ranges, "ml_quality": quality}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", required=True)
    ap.add_argument("--outdir", default="analysis")
    args = ap.parse_args()
    path = lambda n: os.path.join(args.outdir, n)
    with open(path("correlation.json")) as fh:
        correlation = json.load(fh)
    features = pcl.load_rows(path("ml_features.csv"), path("behavior.json"),
                             path("research.json"))
    out = build(pco.load_traffic(args.csv), correlation, features)
    with open(path("story.json"), "w") as fh:
        json.dump(out, fh, separators=(",", ":"))
    print("stories:", len(out["sources"]), "ip ranges:", len(out["ip_ranges"]))


if __name__ == "__main__":
    main()
