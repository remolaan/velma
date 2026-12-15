"""JSON APIs, including the Grafana datasource endpoints.

Response keys mirror the legacy stdlib console so existing dashboards keep
working. The data is read from SQLite, not the analysis JSON files.
"""
from __future__ import annotations

import collections
import datetime

from flask import Blueprint, jsonify, request

from .context import console
from ..services import legacy

bp = Blueprint("api", __name__, url_prefix="/api")

SERVICE = legacy.web.SERVICE


def _source(research, src):
    return next((item for item in research["dossiers"] if item["src"] == src), None)


def _param(name, default=""):
    return (request.args.get(name) or default).strip()


@bp.get("/grafana/sources")
def grafana_sources():
    research = console().research()
    return jsonify([
        {
            "src": d["src"],
            "country": d["country"],
            "class": d["label"],
            "risk": d["risk"],
            "sessions": d["sessions"],
            "bytes": d["bytes"],
            "ports": d["uniq_dports"],
            "entropy": d["port_entropy"],
            "rate_60s": d.get("max_rate_60s"),
            "minutes": d["duration_min"],
            "first_seen": d["first_seen"],
            "last_seen": d["last_seen"],
            "flags": ", ".join(d.get("flags", [])),
            "top_port": d["top_port"],
            "chain": " > ".join(c["stage"] for c in d.get("chain", [])),
        }
        for d in research["dossiers"]
    ])


@bp.get("/grafana/coordinated")
def grafana_coordinated():
    research = console().research()
    return jsonify([
        {
            "port": c["dport"],
            "service": c["service"],
            "interval_s": c["interval_band_s"],
            "sources": c["sources"],
            "examples": ", ".join(c["examples"]),
        }
        for c in research.get("coordinated", [])
    ])


@bp.get("/grafana/source")
def grafana_source():
    research = console().research()
    d = _source(research, _param("src"))
    if not d:
        return jsonify([])
    return jsonify([
        {
            "src": d["src"],
            "country": d["country"],
            "class": d["label"],
            "risk": d["risk"],
            "sessions": d["sessions"],
            "bytes_mb": round(d["bytes"] / 1e6, 2),
            "ports": d["uniq_dports"],
            "entropy": d["port_entropy"],
            "rate_60s": d.get("max_rate_60s"),
            "minutes": d["duration_min"],
            "first_seen": d["first_seen"],
            "last_seen": d["last_seen"],
            "flags": ", ".join(d.get("flags", [])),
            "chain": " > ".join(c["stage"] for c in d.get("chain", [])),
            "top_port": f"{d['top_port']} ({d['top_port_service']})",
            "beacons": len(d.get("beacons", [])),
        }
    ])


@bp.get("/grafana/source-ports")
def grafana_source_ports():
    d = _source(console().research(), _param("src"))
    return jsonify([
        {"port": p, "service": SERVICE.get(p, ""), "sessions": n}
        for p, n in (d.get("top_ports", []) if d else [])
    ])


@bp.get("/grafana/source-apps")
def grafana_source_apps():
    d = _source(console().research(), _param("src"))
    return jsonify([
        {"app": a, "sessions": n} for a, n in (d.get("top_apps", []) if d else [])
    ])


@bp.get("/grafana/source-end")
def grafana_source_end():
    d = _source(console().research(), _param("src"))
    return jsonify([
        {"reason": k, "count": v}
        for k, v in (d.get("end_reasons", {}).items() if d else [])
    ])


@bp.get("/grafana/source-chain")
def grafana_source_chain():
    d = _source(console().research(), _param("src"))
    return jsonify(d.get("chain", []) if d else [])


@bp.get("/grafana/source-beacons")
def grafana_source_beacons():
    d = _source(console().research(), _param("src"))
    return jsonify([
        {
            "dst": b["dst"],
            "dport": b["dport"],
            "events": b["n"],
            "mean_s": b["mean_s"],
            "cv": b["cv"],
        }
        for b in (d.get("beacons", []) if d else [])
    ])


@bp.get("/grafana/events")
def grafana_events():
    src = _param("src")
    try:
        limit = min(int(request.args.get("limit", 1000)), 5000)
    except ValueError:
        limit = 1000
    rows = console().events().get(src, [])[:limit]
    return jsonify([
        {
            "time": datetime.datetime.fromtimestamp(e[0]).astimezone().isoformat(),
            "dst": e[1],
            "dport": e[2],
            "sport": e[3],
            "proto": e[4],
            "app": e[5],
            "action": e[6],
            "bytes": e[7],
            "elapsed": e[8],
            "end": e[9],
            "rule": e[10],
        }
        for e in rows
    ])


@bp.get("/grafana/meta")
def grafana_meta():
    research = console().research()
    counts = collections.Counter(d["label"] for d in research["dossiers"])
    meta = research["meta"]
    return jsonify([
        {
            "sessions": meta["sessions"],
            "sources": len(research["dossiers"]),
            "flagged": sum(v for k, v in counts.items() if k != "background"),
            "scanners": counts.get("port_scan", 0),
            "cred_attacks": counts.get("credential_attack", 0),
            "start": meta["start"],
            "end": meta["end"],
        }
    ])


@bp.get("/grafana/timeline")
def grafana_timeline():
    out = []
    for minute, n in console().research()["meta"].get("timeline", []):
        try:
            moment = datetime.datetime.strptime(minute, "%Y-%m-%d %H:%M")
            iso = moment.astimezone().isoformat()
        except (TypeError, ValueError):
            continue
        out.append({"time": iso, "sessions": n})
    return jsonify(out)


@bp.get("/grafana/top-sources")
def grafana_top_sources():
    dossiers = console().research()["dossiers"]
    return jsonify([
        {
            "src": d["src"],
            "sessions": d["sessions"],
            "risk": d["risk"],
            "ports": d["uniq_dports"],
            "bytes": d["bytes"],
            "class": d["label"],
        }
        for d in sorted(dossiers, key=lambda item: -item["sessions"])[:20]
    ])


@bp.get("/grafana/classes")
def grafana_classes():
    counts = collections.Counter(
        d["label"] for d in console().research()["dossiers"]
    )
    return jsonify([
        {"class": key, "count": value} for key, value in counts.most_common()
    ])


@bp.get("/grafana/risk")
def grafana_risk():
    dossiers = console().research()["dossiers"][:40]
    return jsonify([
        {"src": d["src"], "risk": d["risk"], "sessions": d["sessions"],
         "class": d["label"]}
        for d in dossiers
    ])


@bp.get("/grafana/ports")
def grafana_ports():
    agg = collections.Counter()
    for d in console().research()["dossiers"]:
        for port, n in d.get("top_ports", []):
            agg[port] += n
    return jsonify([
        {"port": port, "service": SERVICE.get(port, ""), "sessions": n}
        for port, n in agg.most_common(25)
    ])


@bp.get("/grafana/campaigns")
def grafana_campaigns():
    return jsonify(console().research().get("campaigns", []))


@bp.get("/grafana/series")
def grafana_series():
    d = _source(console().research(), _param("src"))
    if not d:
        return jsonify([])
    base = datetime.datetime.fromisoformat(d["first_seen"])
    return jsonify([
        {
            "time": (base + datetime.timedelta(minutes=i)).astimezone().isoformat(),
            "sessions": n,
        }
        for i, n in d.get("series", [])
    ])


@bp.get("/summary")
def summary():
    research = console().research()
    return jsonify({
        "meta": research["meta"],
        "campaigns": research.get("campaigns", []),
        "coordinated": research.get("coordinated", []),
    })


@bp.get("/sources")
def sources():
    return jsonify([
        {
            key: d[key]
            for key in (
                "src", "country", "label", "risk", "sessions",
                "uniq_dports", "flags", "first_seen",
            )
        }
        for d in console().research()["dossiers"]
    ])


@bp.get("/search")
def search():
    """Small, ranked typeahead used by the global command palette."""
    q = _param("q").lower()
    try:
        limit = max(1, min(30, int(_param("limit", "12"))))
    except ValueError:
        limit = 12
    if not q:
        return jsonify([])
    c = console()
    behavior = c.behavior() or {}
    research = c.research()
    preds = {p["src"]: p for p in (c.classification() or {}).get("predictions", [])}
    rows: dict[str, dict] = {}
    for case in behavior.get("cases", []):
        src = case["src"]
        verdict = case.get("verdict") or ""
        label = case.get("label") or ""
        country = case.get("country") or ""
        hay = " ".join((src, verdict, label, country)).lower()
        if q not in hay:
            continue
        pred = preds.get(src) or {}
        rows[src] = {
            "src": src,
            "country": country,
            "verdict": verdict,
            "label": label,
            "sessions": case.get("sessions") or 0,
            "risk": case.get("risk") or 0,
            "automation": case.get("automation_score") or 0,
            "ml": pred.get("p_attack"),
            "kind": "case",
        }
    for d in research.get("dossiers", []):
        src = d["src"]
        if src in rows:
            continue
        verdict = d.get("label") or ""
        hay = " ".join((src, verdict, d.get("country") or "")).lower()
        if q not in hay:
            continue
        rows[src] = {
            "src": src,
            "country": d.get("country") or "",
            "verdict": verdict,
            "label": verdict,
            "sessions": d.get("sessions") or 0,
            "risk": d.get("risk") or 0,
            "automation": 0,
            "ml": None,
            "kind": "source",
        }

    def rank(item):
        src = item["src"]
        exact = 0 if src == q else 1 if src.startswith(q) else 2
        return (exact, -float(item["automation"] or 0),
                -float(item["risk"] or 0), -int(item["sessions"] or 0))

    return jsonify(sorted(rows.values(), key=rank)[:limit])


@bp.get("/source/<path:ip>")
def source(ip: str):
    d = _source(console().research(), ip)
    return jsonify(d if d else {"error": "not found"})
