"""Correlation plots, report dashboard and printable report (stdlib only).

Colours are CSS variables so the same SVG works on the dark console and the
light printable report.
"""
import collections
import datetime
import html

STATUS = [("corroborated", "--c1", "Corroborated"),
          ("threat only", "--c2", "Threat only"),
          ("traffic only", "--c3", "Traffic only")]
COLOUR = {k: v for k, v, _ in STATUS}
SEVERITY = ["critical", "high", "medium", "low", "informational"]
NEXT_STEP = {
    "recon": "Review which targets answered; check for follow-on sessions from this source.",
    "ddos": "Check target health and DoS / Zone Protection profiles.",
    "appflood": "Check web server connection limits and request logs.",
    "webexploit": "Check web server logs for the response to the flagged request.",
    "malware": "Confirm the verdict and action; check the receiving host for the file.",
    "c2": "Verify the internal host and destination; isolate if unexplained.",
    "blended": "Review the full session history; each signal alone is weak.",
}
CHART_CSS = """
:root{--c1:#3987e5;--c2:#d95926;--c3:#199e70;--grid:#30363d;--ink:#c9d1d9;--mute:#8b949e}
.vz{display:block;width:100%;height:auto}
.vz text{fill:var(--mute);font:11px ui-monospace,Menlo,monospace}
.vz text.v{fill:var(--ink)}
.key{display:flex;gap:16px;font-size:12px;margin-bottom:8px}
.key i{display:inline-block;width:9px;height:9px;border-radius:2px;margin-right:6px}
"""


def esc(v):
    return html.escape(str(v), quote=True)


def when(t, fmt="%m-%d %H:%M"):
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime(fmt)


def key():
    return "<div class='key'>" + "".join(
        f"<span><i style='background:var({c})'></i>{label}</span>"
        for _, c, label in STATUS) + "</div>"


def category_bars(K):
    """Stacked findings per category, split by evidence status."""
    counts = collections.Counter((f["category"], f["status"]) for f in K["findings"])
    totals = collections.Counter(f["category"] for f in K["findings"])
    top = max(totals.values(), default=1)
    out = [f"<svg class='vz' role='img' aria-label='Findings per attack category' "
           f"viewBox='0 0 800 {len(K['categories']) * 28}'>"]
    for i, c in enumerate(K["categories"]):
        y, x = i * 28, 280
        out.append(f"<text x='0' y='{y + 18}'>{esc(c['name'])}</text>")
        for status, colour, label in STATUS:
            n = counts[(c["key"], status)]
            if n:
                w = 470 * n / top
                out.append(f"<rect x='{x:.1f}' y='{y + 6}' width='{max(w - 2, 2):.1f}' "
                           f"height='16' rx='3' fill='var({colour})'>"
                           f"<title>{esc(c['name'])}: {n} {label.lower()}</title></rect>")
                x += w
        total = totals[c["key"]]
        text = total or ("not evaluated" if not K["meta"]["threat_loaded"]
                         and (c["needs_threat"] or c["key"] == "blended") else 0)
        out.append(f"<text class='v' x='{x + 6:.1f}' y='{y + 18}'>{text}</text>")
    return "".join(out) + "</svg>"


def swimlane(K):
    """When each finding was active, one lane per category."""
    found = K["findings"]
    if not found:
        return "<p>No findings to plot.</p>"
    lo = min(f["first"] for f in found)
    hi = max(max(f["last"] for f in found), lo + 60)
    cats = K["categories"]
    h = len(cats) * 28 + 24
    X = lambda t: 280 + 500 * (t - lo) / (hi - lo)
    out = [f"<svg class='vz' role='img' aria-label='Finding timeline' viewBox='0 0 800 {h}'>"]
    for i, c in enumerate(cats):
        y = i * 28 + 14
        out.append(f"<text x='0' y='{y + 4}'>{esc(c['name'])}</text>"
                   f"<line x1='280' x2='780' y1='{y}' y2='{y}' stroke='var(--grid)'/>")
        for f in (f for f in found if f["category"] == c["key"]):
            out.append(f"<rect x='{X(f['first']):.1f}' y='{y - 6}' "
                       f"width='{max(X(f['last']) - X(f['first']), 8):.1f}' height='12' rx='4' "
                       f"fill='var({COLOUR[f['status']]})' fill-opacity='.9'>"
                       f"<title>{esc(f['src'])} · {esc(f['status'])} · "
                       f"{when(f['first'])} to {when(f['last'])} UTC</title></rect>")
    for k, anchor in ((0, "start"), (.5, "middle"), (1, "end")):
        t = lo + (hi - lo) * k
        out.append(f"<text x='{X(t):.1f}' y='{h - 6}' text-anchor='{anchor}'>{when(t)}</text>")
    return "".join(out) + "</svg>"


def columns(points, label, span=()):
    """[(minute text, count)] as one column chart with its own axis."""
    if not points:
        return "<p>No data.</p>"
    parse = lambda s: int(datetime.datetime.strptime(s, "%Y-%m-%d %H:%M").replace(
        tzinfo=datetime.timezone.utc).timestamp()) // 60
    data = {parse(m): n for m, n in points}
    others = [parse(m) for m, _ in span]
    lo, hi = min(list(data) + others), max(list(data) + others)
    # At most 120 columns; each is the sum of its minutes.
    size = max(1, (hi - lo) // 120 + 1)
    bins = collections.Counter()
    for m, n in data.items():
        bins[(m - lo) // size] += n
    count, top = (hi - lo) // size + 1, max(bins.values()) or 1
    step = 740 / count
    out = [f"<svg class='vz' role='img' aria-label='{esc(label)}' viewBox='0 0 800 140'>"]
    for f in (0, .5, 1):
        y = 110 - 96 * f
        out.append(f"<line x1='50' x2='790' y1='{y}' y2='{y}' stroke='var(--grid)'/>"
                   f"<text x='44' y='{y + 4}' text-anchor='end'>{top * f:.0f}</text>")
    for i in range(count):
        n = bins[i]
        if n:
            bh = max(96 * n / top, 2)
            out.append(f"<rect x='{50 + i * step:.1f}' y='{110 - bh:.1f}' "
                       f"width='{max(min(step - 2, 24), 1):.1f}' height='{bh:.1f}' rx='2' "
                       f"fill='var(--c1)'><title>{when((lo + i * size) * 60)} UTC: {n} "
                       f"{esc(label)}</title></rect>")
    out.append(f"<text x='50' y='132'>{when(lo * 60)}</text>"
               f"<text x='790' y='132' text-anchor='end'>{when(hi * 60)}</text>")
    return "".join(out) + "</svg>"


def priority(K):
    rank = {s: i for i, s in enumerate(SEVERITY)}
    return sorted(K["findings"], key=lambda f: (
        f["status"] != "corroborated", rank.get(f.get("severity"), 9), f["first"]))


def summary(K):
    meta, found = K["meta"], K["findings"]
    names = {c["key"]: c["name"] for c in K["categories"]}
    if not found:
        text = ["No findings at the current thresholds. This does not prove there was no attack."]
    else:
        both = sum(f["status"] == "corroborated" for f in found)
        text = [f"Findings: {len(found)}. Sources involved: {len({f['src'] for f in found})}."]
        if meta["threat_loaded"]:
            text.append(f"Supported by both TRAFFIC and THREAT logs: {both}.")
        first = priority(K)[0]
        text.append(f"Review first: {first['src']} ({names[first['category']]}, "
                    f"{first['status']}).")
    if not meta["threat_loaded"]:
        text.append("No THREAT log was loaded, so exploit, malware and blended "
                    "activity was not evaluated.")
    return " ".join(text)


def kpis(K, R):
    meta, found = K["meta"], K["findings"]
    na = "not loaded"
    items = [(f"{meta['sessions']:,}", "sessions"),
             (f"{meta['alerts']:,}" if meta["threat_loaded"] else na, "threat alerts"),
             (len(found), "findings"),
             (sum(f["status"] == "corroborated" for f in found)
              if meta["threat_loaded"] else na, "corroborated"),
             (len({f["src"] for f in found}), "sources to review"),
             (f"{R['meta']['sources']:,}", "sources seen")]
    return "<div class='kpis'>" + "".join(
        f"<div class='kpi'><div class='n'>{n}</div><div class='l'>{label}</div></div>"
        for n, label in items) + "</div>"


def action_table(K, limit, link=True):
    names = {c["key"]: c["name"] for c in K["categories"]}
    out = ["<p class='meta'>Ordered by corroboration first, then severity.</p>"
           "<table><tr><th>#</th><th>Source</th><th>Category</th><th>Evidence</th>"
           "<th>Severity</th><th>Next step</th></tr>"]
    for i, f in enumerate(priority(K)[:limit], 1):
        src = (f"<a class='mono' href='/source/{esc(f['src'])}'>{esc(f['src'])}</a>"
               if link else esc(f["src"]))
        evidence = "<br>".join(esc(x) for x in (f["traffic"] + f["threat"])[:3])
        out.append(f"<tr><td>{i}</td><td>{src}</td><td>{esc(names[f['category']])}</td>"
                   f"<td>{esc(f['status'])}<br>{evidence}</td>"
                   f"<td>{esc(f.get('severity') or 'not rated')}</td>"
                   f"<td>{esc(NEXT_STEP[f['category']])}</td></tr>")
    out.append("</table>")
    if len(K["findings"]) > limit:
        out.append(f"<p class='meta'>Showing {limit} of {len(K['findings']):,} findings.</p>")
    return "".join(out) if K["findings"] else "<p>Nothing to action.</p>"


def plots(K, R, card="card"):
    def box(title, body):
        return f"<h2>{title}</h2><div class='{card}'>{body}</div>"
    out = [box("Findings by attack category", key() + category_bars(K)),
           box("When it happened (UTC log time)", key() + swimlane(K)),
           box("Sessions over time",
               columns(R["meta"].get("timeline", []), "sessions",
                       K.get("alert_timeline", [])))]
    if K["meta"]["threat_loaded"]:
        out.append(box("Threat alerts over time",
                       columns(K.get("alert_timeline", []), "alerts",
                               R["meta"].get("timeline", []))))
        sev = K.get("severity", {})
        rows = "".join(f"<tr><td>{s}</td><td>{sev.get(s, 0):,}</td></tr>" for s in SEVERITY)
        out.append(box("Alerts by severity",
                       f"<table><tr><th>Severity</th><th>Alerts</th></tr>{rows}</table>"))
    return "".join(out)


def dashboard(K, R):
    return ("<h1>Report Dashboard</h1>"
            f"<div class='sub'>{esc(R['meta']['start'])} → {esc(R['meta']['end'])}</div>"
            "<p><a class='btn' href='/reports/incident'>Open printable report</a> "
            "<a class='btn ghost' href='/reports/incident?download=1'>Download HTML</a> "
            "<a class='btn ghost' href='/reports/findings.csv'>Findings CSV</a></p>"
            + kpis(K, R) + f"<div class='note'>{esc(summary(K))}</div>"
            + plots(K, R) + "<h2>What to review first</h2>" + action_table(K, 10))


PRINT_CSS = """
:root{--c1:#2a78d6;--c2:#eb6834;--c3:#1baf7a;--grid:#e3e3e0;--ink:#111;--mute:#555}
body{max-width:900px;margin:0 auto;padding:24px 16px;color:#111;background:#fff;
font:13px/1.5 system-ui,sans-serif}
h1{margin:0}h2{font-size:15px;border-bottom:1px solid #ccc;padding-bottom:4px;margin-top:26px}
table{width:100%;border-collapse:collapse}
th,td{border:1px solid #ddd;padding:5px 7px;text-align:left;vertical-align:top;font-size:12px}
.kpis{display:grid;grid-template-columns:repeat(3,1fr);gap:8px;margin-top:14px}
.kpi{border:1px solid #ddd;border-radius:6px;padding:8px}.kpi .n{font-size:20px;font-weight:600}
.kpi .l,.meta{color:#555;font-size:11px}
@media print{.block,tr,.kpis{break-inside:avoid}h2{break-after:avoid}
*{-webkit-print-color-adjust:exact;print-color-adjust:exact}}
"""


def printable(K, R):
    th = K["meta"]["thresholds"]
    limits = ["Findings are rule-based leads, not proof of compromise.",
              "ACC-style context is recomputed from TRAFFIC logs and is not independent evidence.",
              "Logs hold metadata only: no payloads or commands.",
              "The firewall is monitor-only for honeypot traffic."]
    return ("<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width,initial-scale=1'>"
            f"<title>Velma incident report</title><style>{CHART_CSS}{PRINT_CSS}</style></head><body>"
            "<h1>Velma Incident Report</h1>"
            f"<p class='meta'>Period {esc(R['meta']['start'])} → {esc(R['meta']['end'])}</p>"
            f"<h2>Summary</h2><p>{esc(summary(K))}</p>" + kpis(K, R)
            + "<h2>Priority findings</h2>" + action_table(K, 25, link=False)
            + plots(K, R, card="block")
            + "<h2>Method and limits</h2><ul>"
            + "".join(f"<li>{x}</li>" for x in limits) + "</ul>"
            + "<p class='meta'>Thresholds: "
            + esc(", ".join(f"{k}={v}" for k, v in th.items())) + "</p></body></html>")
