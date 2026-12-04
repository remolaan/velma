#!/usr/bin/env python3
"""Correlate PAN-OS TRAFFIC and (optional) THREAT logs per attack category.

Output: <outdir>/correlation.json

ACC-style signals are recomputed here from the TRAFFIC export. PAN-OS ACC is a
view over the same logs, so it adds context but is NOT independent
corroboration: only TRAFFIC + THREAT agreement counts as "corroborated".

Thresholds are starting points. Tune them against your own baseline.
"""
import argparse
import bisect
import collections
import csv
import datetime
import json
import os
import statistics

import velma_trends

TH = {
    "scan_targets_60s": 15,    # distinct (dst, dport) from one source
    "flood_conns_60s": 300,    # new sessions to one (dst, dport)
    "web_conns_60s": 100,      # new web sessions to one (dst, dport)
    "slow_concurrent": 20,     # concurrent long, small web sessions
    "slow_elapsed": 60,        # seconds
    "slow_bytes": 5000,
    "beacon_sessions": 6,
    "beacon_cv": 0.2,
    "beacon_bytes": 5000,      # median
    "threat_slack": 300,       # seconds either side of a Session ID match
    "blend_window": 900,
}
WEB_PORTS = {"80", "443", "8080", "8088", "8443"}

CATEGORIES = [
    ("recon", "Network reconnaissance / port scanning"),
    ("ddos", "Volumetric / protocol DDoS"),
    ("appflood", "Application-layer flood"),
    ("webexploit", "Web / application exploitation"),
    ("malware", "Malware delivery / staged payloads"),
    ("c2", "C2 beaconing"),
    ("blended", "Blended / multi-technique"),
]
# Rows that TRAFFIC metadata alone cannot detect.
NEEDS_THREAT = {"webexploit", "malware"}


def ts(s):
    try:
        d = datetime.datetime.strptime(s.strip(), "%Y/%m/%d %H:%M:%S")
        return int(d.replace(tzinfo=datetime.timezone.utc).timestamp())
    except (ValueError, AttributeError):
        return None


def num(s):
    try:
        return int(s)
    except (TypeError, ValueError):
        return 0


def pick(row, *names):
    for n in names:
        if row.get(n):
            return row[n].strip()
    return ""


def load_traffic(path):
    out = []
    with open(path, newline="", encoding="utf-8-sig") as fh:
        for x in csv.DictReader(fh):
            end = ts(x.get("Receive Time", ""))
            if end is None or pick(x, "Type").upper() not in ("", "TRAFFIC"):
                continue
            elapsed = num(x.get("Elapsed Time (sec)"))
            out.append({
                # Receive Time is when the log arrived (normally session end),
                # so rates use the estimated start.
                "t": end - elapsed, "end": end, "elapsed": elapsed,
                "src": pick(x, "Source address"),
                "dst": pick(x, "Destination address"),
                "dport": pick(x, "Destination Port"),
                "bytes": num(x.get("Bytes")),
                "szone": pick(x, "Source Zone"),
                "sid": pick(x, "Session ID"),
                "end_reason": pick(x, "Session End Reason"),
            })
    out.sort(key=lambda r: r["t"])
    return out


def load_threat(path):
    out = []
    with open(path, newline="", encoding="utf-8-sig") as fh:
        for x in csv.DictReader(fh):
            t = ts(x.get("Receive Time", ""))
            if t is None:
                continue
            out.append({
                "t": t,
                "src": pick(x, "Source address"),
                "dst": pick(x, "Destination address"),
                "sid": pick(x, "Session ID"),
                "sub": pick(x, "Threat/Content Type").lower(),
                "name": pick(x, "Threat/Content Name", "Threat ID/Name",
                             "Threat/Content", "Threat ID", "URL"),
                "cat": pick(x, "thr_category", "Threat Category", "Category",
                            "URL Category").lower(),
                "sev": pick(x, "Severity").lower(),
            })
    return out


def threat_category(a):
    sub, text = a["sub"], (a["name"] + " " + a["cat"]).lower()
    if sub == "scan":
        return "recon"
    if sub == "flood":
        return "ddos"
    if sub in ("virus", "wildfire-virus") or (sub == "wildfire" and "malicious" in text):
        return "malware"
    if sub in ("spyware", "dns", "url") and any(
            k in text for k in ("command-and-control", "c2", "dns-c2", "beacon")):
        return "c2"
    if sub == "vulnerability":
        if any(k in text for k in ("slowloris", "http flood", "denial of service", "dos")):
            return "appflood"
        if any(k in text for k in ("sql", "xss", "cross-site", "remote code",
                                   "code-execution", "command injection")):
            return "webexploit"
    return None


def peak_window(rows, key, window=60):
    """Largest number of distinct key values (or rows) inside one window."""
    best, span, j, win = 0, None, 0, collections.Counter()
    for r in rows:
        win[key(r)] += 1
        while r["t"] - rows[j]["t"] >= window:
            k = key(rows[j])
            win[k] -= 1
            if not win[k]:
                del win[k]
            j += 1
        if len(win) > best:
            best, span = len(win), (rows[j]["t"], r["t"])
    return best, span


def peak_concurrent(rows):
    points = sorted([(r["t"], 1) for r in rows] + [(r["end"], -1) for r in rows])
    cur, best, start, at = 0, 0, None, None
    for t, d in points:
        cur += d
        if d > 0:
            start = t
        if cur > best:
            best, at = cur, (start, t)
    return best, at


SEVERITY = ["critical", "high", "medium", "low", "informational"]


def worst(a, b):
    ranked = [s for s in (a, b) if s in SEVERITY]
    return min(ranked, key=SEVERITY.index) if ranked else ""


def traffic_signals(rows, scale=1.0):
    """{category: [(src, first, last, text)]}. scale<1 finds near-misses."""
    found = collections.defaultdict(list)
    by_src = collections.defaultdict(list)
    by_svc = collections.defaultdict(list)
    by_pair = collections.defaultdict(list)
    for r in rows:
        by_src[r["src"]].append(r)
        by_svc[(r["dst"], r["dport"])].append(r)
        by_pair[(r["src"], r["dst"], r["dport"])].append(r)

    for src, ev in by_src.items():
        n, span = peak_window(ev, lambda r: (r["dst"], r["dport"]))
        if n >= TH["scan_targets_60s"] * scale:
            found["recon"].append((src, *span, f"{n} distinct host:port targets in 60 s"))

    # Floods are measured per target, so distributed sources add up.
    for (dst, port), ev in by_svc.items():
        for cat, limit, label in (("ddos", TH["flood_conns_60s"], "sessions"),
                                  ("appflood", TH["web_conns_60s"], "web sessions")):
            if cat == "appflood" and port not in WEB_PORTS:
                continue
            seq = list(enumerate(ev))
            n, span = peak_window([dict(r, i=i) for i, r in seq], lambda r: r["i"])
            if n >= limit * scale:
                hit = collections.Counter(r["src"] for r in ev if span[0] <= r["t"] <= span[1])
                for src, c in hit.most_common(10):
                    found[cat].append((src, *span, f"{c} of {n} {label} to {dst}:{port} in 60 s"))
        if port in WEB_PORTS:
            slow = [r for r in ev if r["elapsed"] >= TH["slow_elapsed"]
                    and r["bytes"] <= TH["slow_bytes"]]
            n, span = peak_concurrent(slow)
            if n >= TH["slow_concurrent"] * scale:
                for src in sorted({r["src"] for r in slow})[:10]:
                    found["appflood"].append(
                        (src, *span, f"{n} concurrent slow sessions to {dst}:{port}"))

    for (src, dst, port), ev in by_pair.items():
        # Periodic INBOUND traffic is a bot checking in on us, not our C2.
        if ev[0]["szone"] == "INTERNET" or len(ev) < TH["beacon_sessions"] * scale:
            continue
        gaps = [b["t"] - a["t"] for a, b in zip(ev, ev[1:])]
        if len(gaps) < 2 or statistics.mean(gaps) < 5:
            continue
        cv = statistics.pstdev(gaps) / statistics.mean(gaps)
        if cv <= TH["beacon_cv"] / scale and \
                statistics.median(r["bytes"] for r in ev) <= TH["beacon_bytes"]:
            found["c2"].append((src, ev[0]["t"], ev[-1]["t"],
                                f"{len(ev)} outbound sessions to {dst}:{port} every "
                                f"~{statistics.median(gaps):.0f} s (CV {cv:.2f})"))
    return found


def link_threats(threats, rows):
    """Count alerts that tie back to a TRAFFIC session (Session ID + pair + time)."""
    idx = collections.defaultdict(list)
    for r in rows:
        idx[(r["sid"], r["src"], r["dst"])].append(r)
    for a in threats:
        a["linked"] = bool(a["sid"]) and any(
            r["t"] - TH["threat_slack"] <= a["t"] <= r["end"] + TH["threat_slack"]
            for key in ((a["sid"], a["src"], a["dst"]), (a["sid"], a["dst"], a["src"]))
            for r in idx.get(key, []))


def correlate(rows, threats):
    """threats=None means no THREAT export was supplied (unknown, not zero)."""
    minute = collections.Counter(r["t"] // 60 for r in rows)
    vals = list(minute.values())
    limit = statistics.mean(vals) + 3 * statistics.pstdev(vals) if vals else 0
    spikes = {m for m, c in minute.items() if c > limit}
    talkers = [s for s, _ in collections.Counter(r["src"] for r in rows).most_common()]
    rank = {s: i + 1 for i, s in enumerate(talkers)}
    src_minutes = collections.defaultdict(set)
    for r in rows:
        src_minutes[r["src"]].add(r["t"] // 60)
    spike_list = sorted(spikes)

    def acc(src, first, last):
        notes = []
        if rank.get(src, 999) <= 10:
            notes.append(f"#{rank[src]} talker")
        i = bisect.bisect_left(spike_list, first // 60)
        if any(m in src_minutes[src] for m in spike_list[i:] if m <= last // 60):
            notes.append("in a traffic spike")
        return ", ".join(notes)

    findings = {}

    def finding(cat, src, first, last):
        f = findings.get((cat, src))
        if not f:
            f = findings[(cat, src)] = {"category": cat, "src": src, "first": first,
                                        "last": last, "traffic": [], "threat": [],
                                        "severity": "",
                                        "alerts": 0, "linked": 0}
        f["first"], f["last"] = min(f["first"], first), max(f["last"], last)
        return f

    strong = traffic_signals(rows)
    for cat, hits in strong.items():
        for src, a, b, text in hits:
            f = finding(cat, src, a, b)
            if text not in f["traffic"]:
                f["traffic"].append(text)

    if threats is not None:
        link_threats(threats, rows)
        for a in threats:
            cat = threat_category(a)
            if not cat:
                continue
            # In C2 alerts the internal host is the source; keep it that way.
            f = finding(cat, a["src"], a["t"], a["t"])
            f["alerts"] += 1
            f["severity"] = worst(f["severity"], a["sev"])
            f["linked"] += a["linked"]
            text = f"{a['sub']}: {a['name']}" + (f" ({a['sev']})" if a["sev"] else "")
            if text not in f["threat"]:
                f["threat"].append(text)

        # Blended: weak traffic hint AND low-grade alert, no category fired.
        fired = {src for _, src in findings}
        weak = traffic_signals(rows, scale=0.5)
        for cat, hits in weak.items():
            for src, a, b, text in hits:
                if src in fired:
                    continue
                near = [x for x in threats if x["src"] == src
                        and x["sev"] in ("informational", "low", "medium")
                        and a - TH["blend_window"] <= x["t"] <= b + TH["blend_window"]]
                if not near:
                    continue
                f = finding("blended", src, a, b)
                note = f"below threshold ({cat}): {text}"
                if note not in f["traffic"]:
                    f["traffic"].append(note)
                f["threat"] = sorted({f"{x['sub']}: {x['name']} ({x['sev']})" for x in near})
                f["alerts"] = len(near)
                for x in near:
                    f["severity"] = worst(f["severity"], x["sev"])
                f["linked"] = sum(x["linked"] for x in near)

    out = []
    for f in findings.values():
        f["acc"] = acc(f["src"], f["first"], f["last"])
        f["status"] = ("corroborated" if f["traffic"] and f["alerts"] else
                       "traffic only" if f["traffic"] else "threat only")
        out.append(f)
    order = {"corroborated": 0, "threat only": 1, "traffic only": 2}
    out.sort(key=lambda f: (order[f["status"]], f["category"], f["first"]))
    per_minute = collections.Counter(a["t"] // 60 * 60 for a in threats or [])
    return {
        "alert_timeline": [
            [datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M"), n]
            for t, n in sorted(per_minute.items())],
        "severity": dict(collections.Counter(a["sev"] for a in threats or [])),
        "meta": {"sessions": len(rows), "threat_loaded": threats is not None,
                 "alerts": len(threats or []),
                 "linked": sum(a["linked"] for a in threats or []),
                 "unmapped": sum(1 for a in threats or [] if not threat_category(a)),
                 "thresholds": TH},
        "categories": [{"key": k, "name": n, "needs_threat": k in NEEDS_THREAT}
                       for k, n in CATEGORIES],
        "findings": out,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", required=True, help="TRAFFIC export")
    ap.add_argument("--threat-csv", help="THREAT export (optional)")
    ap.add_argument("--outdir", default="analysis")
    args = ap.parse_args()
    threats = load_threat(args.threat_csv) if args.threat_csv else None
    rows = load_traffic(args.csv)
    result = correlate(rows, threats)
    result["trends"] = velma_trends.compute(rows, threats)
    os.makedirs(args.outdir, exist_ok=True)
    with open(os.path.join(args.outdir, "correlation.json"), "w") as fh:
        json.dump(result, fh, indent=1)
    c = collections.Counter(f["category"] for f in result["findings"])
    print("correlation findings:", dict(c))


if __name__ == "__main__":
    main()
