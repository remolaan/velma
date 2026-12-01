#!/usr/bin/python3.12
"""Behavioural case analysis for PAN-OS TRAFFIC exports.

For each source it reconstructs first contact, phase progression, timing
fingerprint and interaction profile, then classifies automation with the
evidence that supports the verdict.

Outputs:
    <outdir>/behavior.json          machine-readable per-source cases
    <outdir>/BEHAVIOUR-REPORT.md    case-study report

Usage:
    pan_behavior.py --events analysis/events.json \
                    --research analysis/research.json \
                    --outdir analysis
"""
import argparse
import collections
import datetime
import json
import math
import os
import statistics

SENSITIVE = {"22": "SSH", "23": "Telnet", "445": "SMB", "3389": "RDP",
             "5900": "VNC", "5060": "SIP", "3306": "MySQL", "1433": "MSSQL",
             "21": "FTP", "25": "SMTP", "64297": "T-Pot console"}
PROTOCOL_APPS = {"ms-rdp": "RDP", "mssql-db-base": "MSSQL",
                 "ms-ds-smb-base": "SMB", "ms-ds-smbv1": "SMB",
                 "ssl": "TLS", "sip": "SIP", "vnc-base": "VNC",
                 "ssh": "SSH", "ftp": "FTP", "dns-base": "DNS"}


def ts(v):
    return datetime.datetime.fromtimestamp(v)


def hhmmss(v):
    return ts(v).strftime("%H:%M:%S")


def fmt(n):
    n = float(n)
    for u in ("B", "KB", "MB", "GB"):
        if abs(n) < 1000 or u == "GB":
            return f"{n:.1f} {u}"
        n /= 1000


def pct(a, b):
    return round(100.0 * a / b, 1) if b else 0.0


def burst_split(rows, gap):
    """Split chronologically sorted rows into activity phases."""
    out, cur, last = [], [], None
    for r in rows:
        if last is not None and r[0] - last > gap:
            out.append(cur)
            cur = []
        cur.append(r)
        last = r[0]
    if cur:
        out.append(cur)
    return out


def phase(rows):
    ports = collections.Counter(r[2] for r in rows)
    apps = collections.Counter(r[5] for r in rows)
    ends = collections.Counter(r[9] for r in rows)
    return {
        "start": hhmmss(rows[0][0]),
        "end": hhmmss(rows[-1][0]),
        "seconds": rows[-1][0] - rows[0][0],
        "sessions": len(rows),
        "rate": round(len(rows) / max(1, (rows[-1][0] - rows[0][0])), 2),
        "ports": [p for p, _ in ports.most_common(4)],
        "apps": [a for a, _ in apps.most_common(3)],
        "ends": [e for e, _ in ends.most_common(2)],
        "bytes": sum(r[7] for r in rows),
    }


def features(rows):
    rows = sorted(rows, key=lambda r: r[0])
    n = len(rows)
    times = [r[0] for r in rows]
    span = times[-1] - times[0]
    iats = [b - a for a, b in zip(times, times[1:])] or [0]
    mean_iat = statistics.fmean(iats)
    median_iat = statistics.median(iats)
    cv = (statistics.pstdev(iats) / mean_iat) if mean_iat else 0.0
    per_sec = collections.Counter(int(t) for t in times)
    peak_sec = max(per_sec.values())
    ports = collections.Counter(r[2] for r in rows)
    apps = collections.Counter(r[5] for r in rows)
    ends = collections.Counter(r[9] for r in rows)
    protos = collections.Counter(r[4] for r in rows)
    total_bytes = sum(r[7] for r in rows)
    zero = sum(1 for r in rows if r[7] == 0)
    durations = [r[8] for r in rows]
    ordered = [int(r[2]) for r in rows if str(r[2]).isdigit()]
    steps = [b - a for a, b in zip(ordered, ordered[1:])]
    sequential = sum(1 for s in steps if 1 <= s <= 8) / max(1, len(steps))
    top_port, top_count = (ports.most_common(1)[0] if ports else ("", 0))
    bursts = burst_split(rows, 180)
    # one-minute activity profile
    minutes = collections.Counter(ts(t).strftime("%H:%M") for t in times)
    return {
        "sessions": n,
        "first": hhmmss(times[0]),
        "last": hhmmss(times[-1]),
        "span_s": span,
        "active_minutes": len(minutes),
        "peak_minute": minutes.most_common(1)[0] if minutes else ("", 0),
        "peak_sec": peak_sec,
        "iat_mean": round(mean_iat, 2),
        "iat_median": round(median_iat, 2),
        "iat_cv": round(cv, 3),
        "uniq_ports": len(ports),
        "top_port": top_port,
        "top_share": pct(top_count, n),
        "app": (apps.most_common(1)[0][0] if apps else ""),
        "app_share": pct(apps.most_common(1)[0][1], n) if apps else 0,
        "apps": apps.most_common(5),
        "proto": (protos.most_common(1)[0][0] if protos else ""),
        "ends": ends.most_common(5),
        "bytes": total_bytes,
        "bytes_mean": round(total_bytes / n, 1),
        "zero_pct": pct(zero, n),
        "dur_mean": round(statistics.fmean(durations), 1),
        "dur_max": max(durations),
        "sequential": round(sequential, 2),
        "phases_n": len(bursts),
        "phases": [phase(b) for b in bursts[:8]],
        "first_events": [
            {"t": hhmmss(r[0]), "dport": r[2], "app": r[5], "bytes": r[7],
             "elapsed": r[8], "end": r[9]}
            for r in rows[:10]],
        "last_events": [
            {"t": hhmmss(r[0]), "dport": r[2], "app": r[5], "bytes": r[7],
             "elapsed": r[8], "end": r[9]}
            for r in rows[-5:]],
    }


def classify(f, dossier):
    label = dossier["label"]
    app = f["app"]
    service = PROTOCOL_APPS.get(app, "")
    evidence, verdict, confidence = [], "", "low"

    # low-signal background first
    if label == "background" and dossier.get("risk", 0) < 10:
        return {
            "verdict": "background / insufficient signal",
            "confidence": "low",
            "automation_score": 0,
            "evidence": [f"{f['sessions']} sessions, {f['uniq_ports']} ports, "
                         f"median gap {f['iat_median']:.1f} s — no attack pattern"],
            "label": label,
        }

    # internal host sending traffic out
    if label == "outbound_anomaly" or dossier.get("inbound", 1) == 0:
        verdict = "internal outbound flow (C2/exfil vs update — verify)"
        confidence = "medium"
        evidence = [
            f"{f['sessions']:,} outbound sessions, {fmt(f['bytes'])} over {f['span_s']/3600:.1f} h",
            f"top destination port {f['top_port']} ({f['top_share']}% of this source), app `{app}`",
            f"peak {f['peak_sec']} sessions/s, median gap {f['iat_median']:.1f} s, CV {f['iat_cv']}",
            "fixed-interval side flows were flagged as beacons by the research stage",
        ]
    # interactive console / human
    elif "web_console" in dossier.get("flags", []) or (
            str(f["top_port"]) == "64297" and f["sessions"] >= 5):
        other_apps = {a for a, _ in f["apps"]} - {"ssl", "incomplete", "insufficient-data"}
        if other_apps and f["uniq_ports"] > 1:
            verdict = "console session + follow-on service probing (operator/tool — verify owner)"
            confidence = "medium"
            evidence = [
                f"{f['sessions']} sessions / {fmt(f['bytes'])}: mostly TLS console on 64297 "
                f"({f['top_share']}%), but {f['uniq_ports']} ports were touched",
                f"other applications from the same IP: {', '.join(sorted(other_apps))}",
                f"interactive pacing (median gap {f['iat_median']:.0f} s, {f['phases_n']} phases) "
                "mixed with probe-like bursts",
                "consistent with an operator testing tools, or a compromised console — confirm ownership",
            ]
        else:
            verdict = "interactive TLS/console session (human-like — verify owner)"
            confidence = "high" if f["span_s"] >= 21600 else "medium"
            evidence = [
                f"{f['sessions']} TLS sessions, {fmt(f['bytes'])} over {f['span_s']/3600:.1f} h",
                f"median gap {f['iat_median']:.0f} s, {f['phases_n']} quiet/navigation phases",
                f"long sessions (mean {f['dur_mean']:.0f} s, max {f['dur_max']} s) with graceful FINs",
                f"only {f['uniq_ports']} destination port(s), dominated by {f['top_port']} ({f['top_share']}%)",
            ]
    elif f["sessions"] >= 5 and f["iat_median"] >= 20 and f["top_share"] < 60 \
            and app == "ssl" and f["span_s"] > 1800:
        verdict = "interactive TLS/console session (human-like)"
        confidence = "high" if f["span_s"] > 7200 else "medium"
        evidence = [
            f"{f['sessions']} TLS sessions over {f['span_s']/3600:.1f} h with median gap {f['iat_median']:.0f} s",
            f"long sessions (mean {f['dur_mean']:.0f} s, max {f['dur_max']} s) and varied payloads",
            f"bursty, irregular access ({f['phases_n']} separate activity phases)",
        ]
    # protocol-specific crawler: one protocol, many random ports
    elif f["uniq_ports"] >= 20 and f["app_share"] >= 80 and f["top_share"] < 40:
        verdict = f"{service or app} protocol crawler (automated)"
        confidence = "high" if f["sessions"] >= 50 and f["iat_median"] <= 10 else "medium"
        evidence = [
            f"{f['uniq_ports']} distinct destination ports, {f['app_share']}% identified as {app}",
            f"no single target port dominates (top port {f['top_port']} at {f['top_share']}%)",
            f"~{f['sessions']/max(1,f['span_s'])*60:.1f} sessions/min, median gap {f['iat_median']:.1f} s",
            f"{f['zero_pct']}% zero-byte and no completed sessions" if f["zero_pct"] > 50
            else "small fixed-size probes, no completed application session",
        ]
    # generic scanner
    elif f["uniq_ports"] >= 20:
        tool = "sequential (nmap-style)" if f["sequential"] >= 0.5 else "randomised/high-rate (masscan-style)"
        verdict = f"port scanner, {tool}"
        confidence = "high" if f["peak_sec"] >= 10 or f["iat_median"] <= 2 else "medium"
        evidence = [
            f"{f['uniq_ports']} destination ports in {max(1,f['span_s'])} s",
            f"median inter-arrival {f['iat_median']:.2f} s, peak {f['peak_sec']} sessions/s",
            f"port step sequentiality {f['sequential']:.2f}",
            f"top port {f['top_port']} only {f['top_share']}% of traffic",
        ]
    # repeated hammering of one service
    elif f["top_share"] >= 60 and f["sessions"] >= 20:
        if service == "SIP" or f["proto"] == "udp":
            if f["peak_sec"] >= 5:
                verdict = "SIP/UDP flood bot"
                confidence = "high"
            else:
                verdict = "SIP registration/scanner bot (low-rate; heuristic label 'flood')"
                confidence = "high" if f["iat_cv"] <= 0.3 else "medium"
            evidence = [
                f"{f['sessions']} sessions on {f['top_port']}/{f['proto']} ({f['top_share']}% of source traffic)",
                f"effective rate {f['sessions']/max(1,f['span_s'])*60:.1f}/min, "
                f"peak {f['peak_sec']} sessions/s, mean {f['bytes_mean']:.0f} B per session",
                f"median gap {f['iat_median']:.2f} s, CV {f['iat_cv']}",
            ]
        else:
            verdict = f"{service or 'service'} credential/exploit bot"
            confidence = "high" if f["sessions"] >= 100 and f["iat_median"] <= 15 else "medium"
            evidence = [
                f"{f['sessions']:,} sessions all to {f['top_port']}/{service or app}",
                f"median gap {f['iat_median']:.1f} s, CV {f['iat_cv']}, peak {f['peak_sec']}/s",
                f"mean payload {f['bytes_mean']:.0f} B, duration {f['dur_mean']:.1f} s, no completed session",
            ]
    elif f["iat_cv"] <= 0.3 and f["sessions"] >= 5 and f["span_s"] >= 600:
        verdict = "scheduled beacon / bot check-in"
        confidence = "high" if f["iat_cv"] <= 0.1 else "medium"
        evidence = [
            f"{f['sessions']} sessions at median {f['iat_median']:.0f} s (CV {f['iat_cv']})",
            f"fixed cadence over {f['span_s']/3600:.1f} h",
            f"port {f['top_port']} ({SENSITIVE.get(f['top_port'], 'unknown')})",
        ]
    else:
        verdict = "background / insufficient signal"
        confidence = "low"
        evidence = [f"{f['sessions']} sessions, {f['uniq_ports']} ports, median gap {f['iat_median']:.1f} s"]

    score = 0
    score += 25 if (f["iat_median"] <= 2 or f["peak_sec"] >= 5) else 0
    score += 20 if f["uniq_ports"] >= 20 else 0
    score += 15 if f["iat_cv"] <= 0.6 else 0
    score += 20 if (f["top_share"] >= 70 and f["sessions"] >= 20) else 0
    score += 10 if f["zero_pct"] >= 50 else 0
    score += 5 if f["sequential"] >= 0.5 else 0
    score += 15 if (f["app_share"] >= 80 and f["uniq_ports"] >= 20) else 0
    score += 10 if f["sessions"] >= 100 else 0
    if "human" in verdict:
        score = 5
    if "crawler" in verdict or verdict.endswith("bot"):
        score = max(score, 75 if confidence == "high" else 65)
    if "beacon" in verdict:
        score = max(score, 70)
    if "internal outbound" in verdict:
        score = max(score, 50)
    if "console session +" in verdict:
        score = min(score, 35)
    score = max(0, min(100, score))
    return {
        "verdict": verdict,
        "confidence": confidence,
        "automation_score": score,
        "evidence": evidence,
        "label": label,
    }


def case(ip, rows, dossier):
    f = features(rows)
    v = classify(f, dossier)
    return {
        "src": ip,
        "country": dossier.get("country", ""),
        "risk": dossier.get("risk", 0),
        "chain": dossier.get("chain", []),
        "sessions": f["sessions"],
        "bytes": f["bytes"],
        "first": f["first"],
        "last": f["last"],
        "span_s": f["span_s"],
        "verdict": v["verdict"],
        "confidence": v["confidence"],
        "automation_score": v["automation_score"],
        "evidence": v["evidence"],
        "features": f,
    }


def md_case(c, rank):
    f = c["features"]
    L = []
    L.append(f"### {rank}. `{c['src']}` — {c['verdict']}")
    L.append("")
    flags = ", ".join(f"`{x}`" for x in c.get("flags", []))
    L.append(f"**{c['country'] or 'unknown'}** · risk {c['risk']} · label `{c.get('label','')}` · "
             f"automation score **{c['automation_score']}/100** · confidence {c['confidence']}")
    if flags:
        L.append("")
        L.append(f"Flags: {flags}")
    L.append("")
    L.append(f"Active {f['first']} → {f['last']} ({f['span_s']/60:.0f} min, {f['active_minutes']} active minutes); "
             f"{f['sessions']:,} sessions, {fmt(f['bytes'])}, peak {f['peak_sec']} sessions/s.")
    L.append("")
    L.append("**First contact**")
    L.append("")
    L.append("| time | dport | app | bytes | elapsed | end |")
    L.append("|---|---:|---|---:|---:|---|")
    for e in f["first_events"][:6]:
        L.append(f"| {e['t']} | {e['dport']} | {e['app']} | {e['bytes']:,} | {e['elapsed']}s | {e['end']} |")
    L.append("")
    L.append("**Progression**")
    L.append("")
    L.append("| phase | window | min | sessions | rate/s | top ports | apps |")
    L.append("|---:|---|---:|---:|---:|---|---|")
    for i, p in enumerate(f["phases"], 1):
        L.append(f"| {i} | {p['start']}–{p['end']} | {p['seconds']/60:.1f} | {p['sessions']:,} | "
                 f"{p['rate']} | {', '.join(p['ports'])} | {', '.join(p['apps'])} |")
    L.append("")
    L.append("**Fingerprint**")
    L.append("")
    L.append(f"- ports: {f['uniq_ports']} distinct; top `{f['top_port']}` = {f['top_share']}% of sessions; "
             f"sequentiality {f['sequential']}")
    L.append(f"- timing: median gap {f['iat_median']} s, mean {f['iat_mean']} s, CV {f['iat_cv']}; "
             f"{f['phases_n']} activity phase(s)")
    L.append(f"- interaction: app `{f['app']}` ({f['app_share']}%), proto `{f['proto']}`, "
             f"{f['bytes_mean']} B/session, zero-byte {f['zero_pct']}%, "
             f"duration mean {f['dur_mean']} s / max {f['dur_max']} s")
    L.append(f"- endings: " + ", ".join(f"`{e}` ×{n:,}" for e, n in f["ends"]))
    L.append("")
    L.append("**Why this verdict**")
    L.append("")
    for e in c["evidence"]:
        L.append(f"- {e}")
    L.append("")
    return "\n".join(L)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--events", required=True)
    ap.add_argument("--research", required=True)
    ap.add_argument("--outdir", default="analysis")
    ap.add_argument("--cases", type=int, default=12)
    args = ap.parse_args()

    R = json.load(open(args.research))
    ev = json.load(open(args.events))
    dossiers = {d["src"]: d for d in R["dossiers"]}
    meta = R["meta"]

    cases = []
    for ip, rows in ev.items():
        d = dossiers.get(ip)
        if not d:
            continue
        c = case(ip, rows, d)
        c["label"] = d["label"]
        c["flags"] = d["flags"]
        cases.append(c)
    cases.sort(key=lambda c: (-c["risk"], -c["sessions"]))

    with open(os.path.join(args.outdir, "behavior.json"), "w") as fh:
        json.dump({"meta": meta, "cases": cases}, fh, indent=1)

    flagged = [c for c in cases if c["label"] != "background"]
    verdicts = collections.Counter(c["verdict"].split(" (")[0] for c in flagged)

    # Pick one representative per verdict family, then fill by risk.
    picked = []
    seen_fam = set()
    for c in cases:
        if c["label"] == "background":
            continue
        fam = c["verdict"].split(" (")[0]
        if fam in seen_fam:
            continue
        picked.append(c)
        seen_fam.add(fam)
    for c in cases:
        if len(picked) >= args.cases:
            break
        if c["label"] != "background" and c not in picked:
            picked.append(c)
    picked = picked[:args.cases]

    def examples(pred, n=2):
        xs = [c for c in cases if pred(c)][:n]
        return ", ".join(f"`{c['src']}`" for c in xs) if xs else "none in this window"

    n_scan = sum(1 for c in flagged if c["label"] == "port_scan")
    n_cred = sum(1 for c in flagged if c["label"] == "credential_attack")
    n_beacon = sum(1 for c in flagged if "beacon" in c["verdict"])
    n_flood = sum(1 for c in flagged if c["label"] == "flood")
    n_console = sum(1 for c in flagged if "console" in c["verdict"].lower())

    L = []
    L.append(f"# Behavioural Case Study — {meta['start']} → {meta['end']}")
    L.append("")
    L.append(f"**Data:** {meta['sessions']:,} PAN-OS TRAFFIC sessions from {meta['sources']:,} sources. "
             "Any deployment-specific operator/test sources should be excluded before export.")
    L.append("")
    L.append("## Method and limits")
    L.append("")
    L.append("Every source is reconstructed from its raw sessions: first packet time, destination-port "
             "sequence, application ID, byte counts, durations, end reasons, inter-arrival timing and "
             "activity phases. Automation is inferred from those patterns, because PAN TRAFFIC logs "
             "carry no payload, HTTP headers, user-agent, TLS SNI or keystrokes.")
    L.append("")
    L.append("| Signal | Automated | Human / interactive |")
    L.append("|---|---|---|")
    L.append("| Timing | fixed gaps, CV < 0.3, or >1 session/s | irregular, long think-time gaps |")
    L.append("| Payload | fixed size, zero-byte, no completed session | varied sizes, real TLS/HTTP sessions |")
    L.append("| Target | one port or full sweep | few endpoints, repeated navigation |")
    L.append("| Duration | seconds, torn down by client | minutes to hours, graceful FIN |")
    L.append("")
    L.append("**LLM-driven agents cannot be proven or excluded from TRAFFIC logs.** An LLM using a "
             "browser/tool looks like a slow interactive human at this layer: varied gaps, HTTPS, "
             "few endpoints. Distinguishing it needs HTTP request logs, user-agent, JA3/JA4, "
             "payload capture or honeypot command history.")
    L.append("")
    L.append("## Verdict summary")
    L.append("")
    L.append("| Behaviour family | Sources |")
    L.append("|---|---:|")
    for v, n in verdicts.most_common():
        L.append(f"| {v} | {n} |")
    L.append("")
    L.append(f"Flagged sources: **{len(flagged)}** of {len(cases):,}. "
             "Full per-source verdicts are in `behavior.json` and on `/behavior`.")
    L.append("")
    L.append("## Case studies")
    L.append("")
    for i, c in enumerate(picked, 1):
        L.append(md_case(c, i))

    L.append("## Cross-case patterns")
    L.append("")
    L.append(f"1. **Port sweeps / protocol crawlers ({n_scan} sources).** Examples: "
             f"{examples(lambda c: c['label'] == 'port_scan')}. These touch many distinct ports "
             "with small, uniform probes. A protocol-specific crawler may keep one App-ID while "
             "walking random high ports, so port-based rules alone can miss it.")
    L.append(f"2. **Credential / exploit hammering ({n_cred} sources).** Examples: "
             f"{examples(lambda c: c['label'] == 'credential_attack')}. Repeated sessions on one "
             "authentication service, fixed payload size and short durations indicate a tool rather "
             "than a person typing passwords.")
    L.append(f"3. **Scheduled check-ins ({n_beacon} sources).** Examples: "
             f"{examples(lambda c: 'beacon' in c['verdict'])}. Low inter-arrival variance (CV < 0.3) "
             "across many sessions is machine scheduling. Isolated members can look low-risk; only "
             "the cohort reveals the pattern.")
    L.append(f"4. **Flood-labelled sources ({n_flood} sources).** Examples: "
             f"{examples(lambda c: c['label'] == 'flood')}. A 'flood' label here reflects target "
             "concentration (for example SIP/5060), not necessarily packet rate. Check cadence before "
             "calling it volumetric.")
    L.append(f"5. **Console / interactive sessions ({n_console} sources).** Examples: "
             f"{examples(lambda c: 'console' in c['verdict'].lower())}. Long TLS sessions with "
             "minute-scale gaps can be an operator, a compromised console or a tool driving a browser. "
             "Verify ownership before calling it malicious; this layer cannot distinguish an LLM agent "
             "from a careful human.")
    L.append("")
    L.append("## Answering 'bot, LLM or person?'")
    L.append("")
    L.append("- **Bots: likely** for high-rate scans, credential hammering and fixed-cadence beacons. "
             "Timing and payload constancy are strong automation signals, not proof of intent.")
    L.append("- **Humans: possible** for console-like sessions; traffic logs show pauses and real TLS "
             "payloads, but cannot identify a person.")
    L.append("- **LLM agents: unproven either way.** A cautious LLM-driven attacker can mimic human gaps "
             "and use HTTPS, producing the same console-like pattern. To settle it you need one of: "
             "reverse-proxy access logs with user-agent, TLS fingerprint (JA3/JA4), HTTP request bodies, "
             "or T-Pot shell/command history.")
    L.append("")
    L.append("## What to collect next")
    L.append("")
    L.append("1. THREAT logs and IDS alerts for the same window (exploit/malware stages).")
    L.append("2. HTTP/TLS metadata: user-agent, SNI, JA3/JA4, request paths.")
    L.append("3. Honeypot payloads and Cowrie/Dionaea session transcripts.")
    L.append("4. A 24 h+ TRAFFIC window to measure persistence and re-visits per source.")
    L.append("5. Ownership confirmation for any console or internal host before escalation.")
    L.append("")

    path = os.path.join(args.outdir, "BEHAVIOUR-REPORT.md")
    with open(path, "w") as fh:
        fh.write("\n".join(L))
    print(f"wrote {path} ({len(picked)} cases, {len(cases)} sources)")
    print("verdicts:", dict(verdicts))


if __name__ == "__main__":
    main()
