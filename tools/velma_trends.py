"""Anomaly timeline and port-by-hour heatmap: computation and SVG.

Times are the log's own clock (parsed as if UTC), using estimated session start.
"""
import collections
import math
import statistics
import urllib.parse

import velma_charts as charts

esc = charts.esc

BINS = (60, 300, 900, 3600, 21600, 86400)
MAX_BINS = 300
TOP_PORTS = 12
MAX_HOUR_COLUMNS = 96


def upper_limit(values):
    """Median plus a robust spread. Only unusually HIGH values are flagged."""
    mid = statistics.median(values)
    mad = statistics.median(abs(v - mid) for v in values)
    return mid, mid + max(3.5 * 1.4826 * mad, 3 * math.sqrt(mid + 1))


def merge(unusual, sources, size):
    """Back-to-back unusual periods are one event; keep the strongest reason."""
    events = []
    for u in unusual:
        last = events[-1] if events else None
        if last and u["i"] == last["last_i"] + 1:
            last["last_i"], last["end"] = u["i"], u["t"] + size
            last["counts"].update(sources[u["i"]])
            if u["score"] > last["score"]:
                last["score"], last["why"] = u["score"], u["why"]
        else:
            events.append({"i": u["i"], "last_i": u["i"], "t": u["t"], "end": u["t"] + size,
                           "why": u["why"], "score": u["score"],
                           "counts": collections.Counter(sources[u["i"]])})
    for e in events:
        e["sources"] = e.pop("counts").most_common(3)
    return sorted(events, key=lambda e: -e["score"])


def timeline(rows, threats):
    if not rows:
        return None
    times = [r["t"] for r in rows] + [a["t"] for a in threats or []]
    lo, hi = min(times), max(times)
    size = next((s for s in BINS if hi // s - lo // s < MAX_BINS), BINS[-1])
    first = lo // size
    n = hi // size - first + 1
    sessions, ports, sources, alerts = [0] * n, [set() for _ in range(n)], {}, [0] * n
    for r in rows:
        i = r["t"] // size - first
        sessions[i] += 1
        ports[i].add(r["dport"])
        sources.setdefault(i, collections.Counter())[r["src"]] += 1
    for a in threats or []:
        alerts[a["t"] // size - first] += 1
    # Judge "normal" on the period the TRAFFIC log covers.
    a = min(r["t"] for r in rows) // size - first
    b = max(r["t"] for r in rows) // size - first + 1
    counts = [len(p) for p in ports]
    mid_s, lim_s = upper_limit(sessions[a:b])
    mid_p, lim_p = upper_limit(counts[a:b])
    unusual = []
    for i in range(a, b):
        why, score = [], 0
        for value, mid, limit, name in ((sessions[i], mid_s, lim_s, "sessions"),
                                        (counts[i], mid_p, lim_p, "distinct ports")):
            if value > limit:
                why.append(f"{value:,} {name} (typical {mid:g})")
                score = max(score, value / limit)
        if why:
            unusual.append({"i": i, "t": (first + i) * size, "why": ", ".join(why),
                            "score": round(score, 2)})
    return {"start": first * size, "size": size, "sessions": sessions,
            "alerts": None if threats is None else alerts,
            "typical": mid_s, "limit": round(lim_s, 1),
            "flagged": [u["i"] for u in unusual], "unusual": merge(unusual, sources, size)}


def heatmap(rows):
    if not rows:
        return None
    hours = sorted({r["t"] // 3600 for r in rows})
    span = hours[-1] - hours[0] + 1
    by_day_hour = span > MAX_HOUR_COLUMNS
    columns = list(range(24)) if by_day_hour else list(range(hours[0], hours[-1] + 1))
    totals = collections.Counter(r["dport"] for r in rows)
    top = [p for p, _ in totals.most_common(TOP_PORTS)]
    index = {p: i for i, p in enumerate(top)}
    labels = [*top, "other below 1024", "other 1024 and up"]
    grid = [[0] * len(columns) for _ in labels]
    for r in rows:
        port = r["dport"]
        row = index.get(port)
        if row is None:
            row = len(top) + (0 if port.isdigit() and int(port) < 1024 else 1)
        hour = r["t"] // 3600
        grid[row][hour % 24 if by_day_hour else hour - hours[0]] += 1
    return {"by_hour_of_day": by_day_hour, "columns": columns, "ports": labels,
            "top": len(top), "grid": grid}


def compute(rows, threats):
    return {"timeline": timeline(rows, threats), "heatmap": heatmap(rows)}


def span_text(size):
    return {60: "1 minute", 300: "5 minutes", 900: "15 minutes", 3600: "1 hour",
            21600: "6 hours", 86400: "1 day"}[size]


def series_svg(T, values, label, limit=None, flagged=()):
    n = len(values)
    top = max(max(values), limit or 0, 1)
    step = 730 / n
    Y = lambda v: 150 - 130 * v / top
    out = [f"<svg class='vz' role='img' aria-label='{esc(label)} over time' viewBox='0 0 800 180'>",
           f"<text x='0' y='10'>{esc(label)} per {span_text(T['size'])}</text>"]
    for f in (0, .5, 1):
        out.append(f"<line x1='60' x2='790' y1='{Y(top * f)}' y2='{Y(top * f)}' "
                   f"stroke='var(--grid)'/><text x='54' y='{Y(top * f) + 4}' "
                   f"text-anchor='end'>{top * f:.0f}</text>")
    if limit is not None:
        out.append(f"<rect x='60' y='{Y(limit):.1f}' width='730' height='{150 - Y(limit):.1f}' "
                   "fill='var(--c1)' fill-opacity='.10'><title>Normal range: up to "
                   f"{limit:g} (typical {T['typical']:g})</title></rect>")
    for i, v in enumerate(values):
        if not v and i not in flagged:
            continue
        odd = i in flagged
        title = (f"{charts.when(T['start'] + i * T['size'])}: {v:,} {label.lower()}"
                 + (" (unusual)" if odd else ""))
        h = max(150 - Y(v), 2)
        x = 60 + i * step
        out.append(f"<rect x='{x:.1f}' y='{150 - h:.1f}' width='{max(step - 1, 1):.1f}' "
                   f"height='{h:.1f}' fill='var({'--c2' if odd else '--c1'})'>"
                   f"<title>{esc(title)}</title></rect>")
        if odd:  # shape as well as colour
            cx = x + max(step - 1, 1) / 2
            out.append(f"<path d='M{cx - 4:.1f} {150 - h - 9:.1f}h8l-4 6z' fill='var(--ink)'/>")
    end = T["start"] + n * T["size"]
    out.append(f"<text x='60' y='172'>{charts.when(T['start'])}</text>"
               f"<text x='790' y='172' text-anchor='end'>{charts.when(end)}</text></svg>")
    return "".join(out)


def timeline_card(T):
    if not T:
        return "<p class='meta'>No sessions to plot.</p>"
    flagged = set(T["flagged"])
    out = ["<div class='card'>",
           series_svg(T, T["sessions"], "Sessions", T["limit"], flagged)]
    if T["alerts"] is None:
        out.append("<p class='meta'>No THREAT log loaded, so alerts are not shown.</p>")
    else:
        out.append(series_svg(T, T["alerts"], "Threat alerts"))
    out.append("<p class='meta'>Shaded: normal range. Orange with a triangle: unusual "
               "sessions or ports. Log time.</p></div>")
    return "".join(out)


def unusual_table(T, limit=15):
    if not T or not T["unusual"]:
        return ("<p class='meta'>No period is far above this log's typical level. "
                "Quiet or steady attacks can still be present.</p>")
    out = ["<table><tr><th>From</th><th>To</th><th>Peak reason, per "
           f"{span_text(T['size'])}</th><th>Busiest sources (sessions)</th></tr>"]
    for u in T["unusual"][:limit]:
        who = ", ".join(f"<a class='mono' href='/investigate/{urllib.parse.quote(s)}'>{esc(s)}</a> "
                        f"({n:,})" for s, n in u["sources"])
        out.append(f"<tr><td>{charts.when(u['t'])}</td><td>{charts.when(u['end'])}</td>"
                   f"<td>{esc(u['why'])}</td>"
                   f"<td>{who or 'none'}</td></tr>")
    out.append("</table>")
    if len(T["unusual"]) > limit:
        out.append(f"<p class='meta'>Showing the {limit} strongest of "
                   f"{len(T['unusual']):,} unusual events.</p>")
    return "".join(out)


def heatmap_card(H):
    if not H:
        return "<p class='meta'>No sessions to plot.</p>"
    cols, grid = H["columns"], H["grid"]
    top = max(max(row) for row in grid) or 1
    cw = 700 / len(cols)
    height = len(H["ports"]) * 22 + 40
    out = [f"<div class='card'><svg class='vz' role='img' aria-label='Sessions by destination "
           f"port and hour' viewBox='0 0 840 {height}'>",
           "<text x='0' y='10'>destination port</text>"]

    def when(c):
        return f"{c:02d}:00" if H["by_hour_of_day"] else charts.when(c * 3600, "%m-%d %H:00")

    for j, (port, row) in enumerate(zip(H["ports"], grid)):
        y = 18 + j * 22
        name = esc(port)
        if j < H["top"] and port.isdigit():
            name = f"<a href='/events?dport={port}'>{name}</a>"
        out.append(f"<text x='128' y='{y + 14}' text-anchor='end'>{name}</text>")
        for i, v in enumerate(row):
            # Log scale in one hue, so one busy port does not hide the rest.
            alpha = 0.18 + 0.82 * math.log1p(v) / math.log1p(top) if v else 0
            fill = f"fill='var(--c1)' fill-opacity='{alpha:.2f}'" if v else "fill='var(--grid)' fill-opacity='.35'"
            out.append(f"<rect x='{134 + i * cw:.1f}' y='{y}' width='{max(cw - 2, 1):.1f}' "
                       f"height='20' rx='2' {fill}><title>port {esc(port)}, {when(cols[i])}: "
                       f"{v:,} sessions</title></rect>")
    every = max(1, len(cols) // 8)
    for i in range(0, len(cols), every):
        out.append(f"<text x='{134 + i * cw:.1f}' y='{height - 6}'>{when(cols[i])}</text>")
    kind = ("hour of day, all days added together" if H["by_hour_of_day"] else "each hour")
    out.append(f"</svg><p class='meta'>Columns: {kind}. Darker is fewer, brighter is more "
               f"(log scale, busiest cell {top:,} sessions). Hover for exact counts.</p></div>")
    return "".join(out)


def page(K):
    data = (K or {}).get("trends")
    if not data:
        return ("<h1>Trends</h1><p class='meta'>No trend data. Run the pipeline again, or "
                "tools/pan_correlate.py.</p>")
    return ("<h1>Trends</h1><h2>Anomaly timeline</h2>" + timeline_card(data["timeline"])
            + "<h2>What stood out</h2>" + unusual_table(data["timeline"])
            + "<h2>Destination port by hour</h2>" + heatmap_card(data["heatmap"])
            + charts.interactive())
