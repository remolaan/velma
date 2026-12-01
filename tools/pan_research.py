#!/usr/bin/python3.12
"""Research-grade PAN-OS traffic analysis.

Produces:
  analysis/research.json      per-source dossiers, campaigns, global stats
  analysis/ml_features.csv    one row per source, features + weak label
  analysis/ml_sequences.jsonl windowed stage sequences for next-step prediction

Usage:
    pan_research.py --csv exports/log.csv --outdir analysis --bin 300
"""
import argparse
import collections
import csv
import datetime
import json
import math
import os
import statistics

SERVICES = {
    "20": "ftp-data", "21": "ftp", "22": "ssh", "23": "telnet", "25": "smtp",
    "53": "dns", "67": "dhcp", "69": "tftp", "80": "http", "110": "pop3",
    "111": "rpcbind", "123": "ntp", "135": "msrpc", "137": "netbios-ns",
    "139": "netbios", "143": "imap", "161": "snmp", "389": "ldap",
    "443": "https", "445": "smb", "465": "smtps", "514": "syslog",
    "587": "submission", "631": "ipp", "993": "imaps", "995": "pop3s",
    "1433": "mssql", "1521": "oracle", "1723": "pptp", "2049": "nfs",
    "2375": "docker", "3306": "mysql", "3389": "rdp", "4444": "metasploit",
    "5060": "sip", "5432": "postgres", "5900": "vnc", "5901": "vnc-1",
    "6379": "redis", "8080": "http-alt", "8088": "http-alt2",
    "8443": "https-alt", "9200": "elasticsearch", "11211": "memcached",
    "27017": "mongodb", "27999": "unknown-27999", "64297": "tpot-ui",
}

BRUTE = {"21", "22", "23", "25", "1433", "3306", "3389", "445", "139",
         "5432", "5900", "6379"}
WEB = {"80", "443", "8080", "8088", "8443", "64297"}
SENSITIVE = BRUTE | WEB | {"1723", "5060", "4444", "9200", "11211", "27017",
                           "2049", "1521", "2375", "27999"}
PROBE = {"4444", "27999", "1723", "11211", "9200", "27017", "2375", "2049",
         "1521", "64297"}


def dt(s):
    try:
        return datetime.datetime.strptime(s, "%Y/%m/%d %H:%M:%S")
    except Exception:
        return None


def num(s, d=0):
    try:
        return int(s)
    except Exception:
        return d


def entropy(counter):
    total = sum(counter.values())
    if total <= 0:
        return 0.0
    h = 0.0
    for c in counter.values():
        p = c / total
        h -= p * math.log2(p)
    return h


def load(path):
    rows = []
    with open(path, newline="", encoding="utf-8-sig") as fh:
        for x in csv.DictReader(fh):
            t = dt(x.get("Receive Time", ""))
            if not t:
                continue
            rows.append({
                "t": t, "src": x.get("Source address", ""),
                "dst": x.get("Destination address", ""),
                "sport": x.get("Source Port", ""),
                "dport": x.get("Destination Port", ""),
                "app": x.get("Application", ""),
                "proto": x.get("IP Protocol", ""),
                "action": x.get("Action", ""),
                "bytes": num(x.get("Bytes")),
                "bsent": num(x.get("Bytes Sent")),
                "brcvd": num(x.get("Bytes Received")),
                "pkts": num(x.get("Packets")),
                "elapsed": num(x.get("Elapsed Time (sec)")),
                "rule": x.get("Rule", ""),
                "szone": x.get("Source Zone", ""),
                "dzone": x.get("Destination Zone", ""),
                "end": x.get("Session End Reason", ""),
                "country": x.get("Source Country", ""),
            })
    rows.sort(key=lambda r: r["t"])
    return rows


def max_distinct_ports(ev, window):
    best, at, win, j = 0, None, collections.Counter(), 0
    for i, e in enumerate(ev):
        win[e["dport"]] += 1
        while (e["t"] - ev[j]["t"]).total_seconds() > window:
            p = ev[j]["dport"]
            win[p] -= 1
            if win[p] <= 0:
                del win[p]
            j += 1
        if len(win) > best:
            best, at = len(win), (ev[j]["t"], e["t"])
    return best, at


def max_rate(ev, window=60):
    best, at, j = 0, None, 0
    for i, e in enumerate(ev):
        while (e["t"] - ev[j]["t"]).total_seconds() > window:
            j += 1
        if i - j + 1 > best:
            best, at = i - j + 1, (ev[j]["t"], e["t"])
    return best, at


def classify(p, flags):
    """Primary behaviour class used as the ML label."""
    if "credential_attack" in flags:
        return "credential_attack"
    if "mass_scan" in flags or "wide_sweep" in flags:
        return "port_scan"
    if "fast_scan" in flags or "slow_sweep" in flags:
        return "port_scan"
    if "service_flood" in flags:
        return "flood"
    if "outbound_anomaly" in flags:
        return "outbound_anomaly"
    if "beacon" in flags:
        return "beacon"
    if "service_enum" in flags:
        return "enumeration"
    return "background"


def dossier(src, ev):
    ev.sort(key=lambda x: x["t"])
    n = len(ev)
    inbound = [x for x in ev if x["szone"] == "INTERNET"]
    base = inbound or ev
    ports = collections.Counter(x["dport"] for x in base)
    apps = collections.Counter(x["app"] for x in base)
    dsts = collections.Counter(x["dst"] for x in base)
    ends = collections.Counter(x["end"] for x in base)
    acts = collections.Counter(x["action"] for x in base)
    protos = collections.Counter(x["proto"] for x in base)
    times = [x["t"] for x in ev]
    deltas = [(times[i + 1] - times[i]).total_seconds()
              for i in range(len(times) - 1)]
    durations = [x["elapsed"] for x in base]

    fast60, fast_at = max_distinct_ports(base, 60)
    rate60, rate_at = max_rate(base, 60)
    uniq_ports = len(ports)
    top_port, top_n = ports.most_common(1)[0]
    seq_ports = sorted(int(p) for p in ports if p.isdigit())
    med_delta = statistics.median(
        [abs(seq_ports[i + 1] - seq_ports[i]) for i in range(len(seq_ports) - 1)]
    ) if len(seq_ports) > 2 else None

    flags = []
    if fast60 >= 30:
        flags.append("mass_scan")
    elif fast60 >= 15:
        flags.append("fast_scan")
    if uniq_ports >= 100:
        flags.append("wide_sweep")
    elif uniq_ports >= 20 and "fast_scan" not in flags and "mass_scan" not in flags:
        flags.append("slow_sweep")
    if top_n >= 50 and top_port in BRUTE:
        flags.append("credential_attack")
    if top_n >= 50 and top_port == "5060":
        flags.append("service_flood")
    if 5 <= uniq_ports <= 19 and inbound and not ({"fast_scan", "mass_scan", "wide_sweep"} & set(flags)):
        flags.append("service_enum")
    if sum(c for p, c in ports.items() if p in PROBE) >= 3:
        flags.append("probe")
    if rate60 >= 100:
        flags.append("rate_spike")
    if "64297" in ports:
        flags.append("web_console")

    # completed sessions (possible success)
    completed = [x for x in base
                 if x["action"] == "allow"
                 and x["end"] in ("tcp-fin", "aged-out")
                 and x["bytes"] >= 1000]
    if completed and n:
        pass

    # periodicity
    beacons = []
    groups = collections.defaultdict(list)
    for x in ev:
        groups[(x["dst"], x["dport"])].append(x["t"])
    for (dst, dport), ts in groups.items():
        if len(ts) < 8 or dport == "53":
            continue
        ts.sort()
        ds = [(ts[i + 1] - ts[i]).total_seconds() for i in range(len(ts) - 1)]
        mean = statistics.mean(ds)
        if mean <= 0:
            continue
        cv = statistics.pstdev(ds) / mean
        if cv < 0.25:
            beacons.append({"dst": dst, "dport": dport, "n": len(ts),
                            "mean_s": round(mean, 1), "cv": round(cv, 3)})
    if beacons:
        flags.append("beacon")

    # outbound anomaly: heavy upload/download to one destination
    out = [x for x in ev if x["szone"] == "SERVER_LAN"]
    if out:
        dsum = collections.Counter()
        for x in out:
            dsum[x["dst"]] += x["bytes"]
        if dsum:
            d, b = dsum.most_common(1)[0]
            if b > 50e6:
                flags.append("outbound_anomaly")

    label = classify(top_port, flags)

    # stage chain
    chain = []
    for x in base:
        p = x["dport"]
        if p in BRUTE:
            st = "credential_attack"
        elif p in WEB:
            st = "web"
        elif p in PROBE:
            st = "probe"
        elif ("mass_scan" in flags or "wide_sweep" in flags
              or "fast_scan" in flags or "slow_sweep" in flags):
            st = "recon"
        else:
            st = "other"
        if not chain or chain[-1]["stage"] != st:
            chain.append({"stage": st, "first": x["t"].isoformat(sep=" "), "n": 1})
        else:
            chain[-1]["n"] += 1

    # risk score 0-100
    r = 0.0
    if "mass_scan" in flags:
        r += 30
    elif "fast_scan" in flags:
        r += 25
    if "wide_sweep" in flags:
        r += 25
    elif "slow_sweep" in flags:
        r += 18
    if "credential_attack" in flags:
        r += min(30, top_n / 50)
    if "service_flood" in flags:
        r += 18
    if "probe" in flags:
        r += 10
    if "beacon" in flags:
        r += 12
    if "outbound_anomaly" in flags:
        r += 20
    if "web_console" in flags:
        r += 12
    r += min(10, n / 200)
    r = min(100, round(r, 1))

    t0 = ev[0]["t"]
    bins = collections.Counter(
        int((x["t"] - t0).total_seconds() // 60) for x in ev)
    series = [[k, bins[k]] for k in sorted(bins)]

    return {
        "src": src,
        "country": ev[0]["country"],
        "first_seen": ev[0]["t"].isoformat(sep=" "),
        "last_seen": ev[-1]["t"].isoformat(sep=" "),
        "duration_min": round((ev[-1]["t"] - ev[0]["t"]).total_seconds() / 60, 1),
        "sessions": n,
        "inbound": len(inbound),
        "bytes": sum(x["bytes"] for x in ev),
        "packets": sum(x["pkts"] for x in ev),
        "uniq_dports": uniq_ports,
        "uniq_dst": len(dsts),
        "port_entropy": round(entropy(ports), 2),
        "top_port": top_port,
        "top_port_service": SERVICES.get(top_port, "unknown"),
        "top_port_sessions": top_n,
        "top_ports": ports.most_common(8),
        "top_apps": apps.most_common(5),
        "top_dst": dsts.most_common(3),
        "end_reasons": dict(ends),
        "actions": dict(acts),
        "protos": dict(protos),
        "fast_ports_60s": fast60,
        "max_rate_60s": rate60,
        "median_port_delta": med_delta,
        "iat_mean": round(statistics.mean(deltas), 1) if deltas else 0,
        "iat_cv": round(statistics.pstdev(deltas) / statistics.mean(deltas), 3)
        if deltas and statistics.mean(deltas) else 0,
        "dur_mean": round(statistics.mean(durations), 1) if durations else 0,
        "dur_max": max(durations) if durations else 0,
        "completed_sessions": len(completed),
        "flags": flags,
        "label": label,
        "risk": r,
        "beacons": beacons[:3],
        "chain": chain[:10],
        "timeline": [
            {"t": x["t"].isoformat(sep=" "), "dport": x["dport"],
             "service": SERVICES.get(x["dport"], ""), "app": x["app"],
             "action": x["action"], "bytes": x["bytes"], "end": x["end"]}
            for x in base[:10]
        ],
        "series": series,
    }


def campaigns(dossiers):
    groups = collections.defaultdict(list)
    for d in dossiers:
        if d["label"] == "background":
            continue
        groups[(d["label"], d["top_port_service"])].append(d)
    out = []
    for (label, svc), members in groups.items():
        if len(members) < 2:
            continue
        out.append({
            "label": label, "service": svc, "sources": len(members),
            "sessions": sum(m["sessions"] for m in members),
            "bytes": sum(m["bytes"] for m in members),
            "examples": [m["src"] for m in sorted(
                members, key=lambda x: -x["risk"])[:5]],
        })
    return sorted(out, key=lambda x: -x["sessions"])


def coordinated(dossiers):
    """Sources sharing a port and near-identical cadence = one campaign."""
    buckets = collections.defaultdict(list)
    for d in dossiers:
        for b in d["beacons"]:
            key = (b["dport"], round(b["mean_s"] / 60) * 60)
            buckets[key].append(d["src"])
    out = []
    for (dport, band), srcs in buckets.items():
        if len(srcs) >= 5:
            out.append({"dport": dport,
                        "service": SERVICES.get(dport, "unknown"),
                        "interval_band_s": band, "sources": len(srcs),
                        "examples": srcs[:5]})
    return sorted(out, key=lambda x: -x["sources"])


def features(d):
    return {
        "src": d["src"],
        "first_seen": d["first_seen"],
        "sessions": d["sessions"],
        "inbound": d["inbound"],
        "bytes_per_session": round(d["bytes"] / d["sessions"], 1) if d["sessions"] else 0,
        "uniq_dports": d["uniq_dports"],
        "uniq_dst": d["uniq_dst"],
        "port_entropy": d["port_entropy"],
        "fast_ports_60s": d["fast_ports_60s"],
        "max_rate_60s": d["max_rate_60s"],
        "iat_mean": d["iat_mean"],
        "iat_cv": d["iat_cv"],
        "dur_mean": d["dur_mean"],
        "dur_max": d["dur_max"],
        "pct_allow": round(d["actions"].get("allow", 0) / d["sessions"] * 100, 1) if d["sessions"] else 0,
        "pct_rst_client": round(d["end_reasons"].get("tcp-rst-from-client", 0) / d["sessions"] * 100, 1) if d["sessions"] else 0,
        "pct_fin": round(d["end_reasons"].get("tcp-fin", 0) / d["sessions"] * 100, 1) if d["sessions"] else 0,
        "pct_aged": round(d["end_reasons"].get("aged-out", 0) / d["sessions"] * 100, 1) if d["sessions"] else 0,
        "pct_tcp": round(d["protos"].get("tcp", 0) / d["sessions"] * 100, 1) if d["sessions"] else 0,
        "pct_udp": round(d["protos"].get("udp", 0) / d["sessions"] * 100, 1) if d["sessions"] else 0,
        "sensitive_ratio": round(sum(c for p, c in d["top_ports"] if p in SENSITIVE) / d["sessions"] * 100, 1) if d["sessions"] else 0,
        "duration_min": d["duration_min"],
        "completed": d["completed_sessions"],
        "label": d["label"],
        "risk": d["risk"],
    }


def sequences(dossiers_rows, bin_sec):
    """Windowed stage sequences: current bin features -> next stage label."""
    by_src = collections.defaultdict(list)
    for r in dossiers_rows:
        if r["szone"] != "INTERNET":
            continue
        by_src[r["src"]].append(r)

    out = []
    for src, ev in by_src.items():
        ev.sort(key=lambda x: x["t"])
        t0 = ev[0]["t"]
        bins = collections.OrderedDict()
        for x in ev:
            idx = int((x["t"] - t0).total_seconds() // bin_sec)
            b = bins.setdefault(idx, {"ports": set(), "n": 0, "bytes": 0,
                                      "brute": 0, "web": 0, "probe": 0,
                                      "rst": 0, "t": x["t"]})
            b["n"] += 1
            b["ports"].add(x["dport"])
            b["bytes"] += x["bytes"]
            if x["dport"] in BRUTE:
                b["brute"] += 1
            elif x["dport"] in WEB:
                b["web"] += 1
            elif x["dport"] in PROBE:
                b["probe"] += 1
            if x["end"].startswith("tcp-rst"):
                b["rst"] += 1
        keys = sorted(bins)
        stages = []
        for k in keys:
            b = bins[k]
            if len(b["ports"]) >= 15:
                stages.append("recon")
            elif b["brute"] >= 10:
                stages.append("brute_force")
            elif b["probe"] > 0:
                stages.append("probe")
            elif b["web"] > 0:
                stages.append("web")
            else:
                stages.append("other")
        for i in range(len(keys) - 1):
            b = bins[keys[i]]
            out.append({
                "src": src,
                "window_start": b["t"].isoformat(sep=" "),
                "sessions": b["n"],
                "uniq_ports": len(b["ports"]),
                "bytes": b["bytes"],
                "rate": b["n"] * 60 / bin_sec,
                "rst_ratio": round(b["rst"] / b["n"], 3) if b["n"] else 0,
                "stage": stages[i],
                "next_stage": stages[i + 1],
            })
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", required=True)
    ap.add_argument("--outdir", default="analysis")
    ap.add_argument("--bin", type=int, default=300)
    args = ap.parse_args()
    os.makedirs(args.outdir, exist_ok=True)

    rows = load(args.csv)
    by_src = collections.defaultdict(list)
    for r in rows:
        by_src[r["src"]].append(r)

    dossiers = [dossier(s, ev) for s, ev in by_src.items()]
    dossiers.sort(key=lambda d: -d["risk"])

    gmin = collections.Counter(r["t"].strftime("%Y-%m-%d %H:%M") for r in rows)

    research = {
        "meta": {
            "source": args.csv,
            "sessions": len(rows),
            "sources": len(dossiers),
            "start": rows[0]["t"].isoformat(sep=" "),
            "end": rows[-1]["t"].isoformat(sep=" "),
            "bin_sec": args.bin,
            "timeline": [[k, gmin[k]] for k in sorted(gmin)],
        },
        "campaigns": campaigns(dossiers),
        "coordinated": coordinated(dossiers),
        "dossiers": dossiers,
    }
    with open(os.path.join(args.outdir, "research.json"), "w") as fh:
        json.dump(research, fh, indent=2)

    # full per-source event log for drill-down (compact arrays)
    events = {
        s: [[int(x["t"].timestamp()), x["dst"], x["dport"], x["sport"],
             x["proto"], x["app"], x["action"], x["bytes"], x["elapsed"],
             x["end"], x["rule"]] for x in ev]
        for s, ev in by_src.items()
    }
    epath = os.path.join(args.outdir, "events.json")
    with open(epath, "w") as fh:
        json.dump(events, fh, separators=(",", ":"))

    # ML feature table
    feat_rows = [features(d) for d in dossiers]
    fpath = os.path.join(args.outdir, "ml_features.csv")
    with open(fpath, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(feat_rows[0].keys()))
        w.writeheader()
        w.writerows(feat_rows)

    # sequence dataset
    seqs = sequences(rows, args.bin)
    spath = os.path.join(args.outdir, "ml_sequences.jsonl")
    with open(spath, "w") as fh:
        for s in seqs:
            fh.write(json.dumps(s) + "\n")

    print(f"sessions={len(rows)} sources={len(dossiers)}")
    print(f"dossiers  -> {os.path.join(args.outdir,'research.json')}")
    print(f"features  -> {fpath} ({len(feat_rows)} rows)")
    print(f"sequences -> {spath} ({len(seqs)} samples)")
    print("\ntop risk:")
    for d in dossiers[:15]:
        print(f"  {d['risk']:5.1f}  {d['src']:16} {d['label']:18} "
              f"{d['sessions']:>6} sess  {d['uniq_dports']:>5} ports  "
              f"{','.join(d['flags'])}")


if __name__ == "__main__":
    main()
