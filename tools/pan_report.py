#!/usr/bin/python3.12
"""Weekly Velma HTML report from research.json + ml_metrics.json.

Usage:
    pan_report.py --research analysis/research.json \
                  --metrics analysis/ml_metrics.json \
                  --outdir analysis
"""
import argparse
import datetime
import html
import json
import os

CSS = """
:root{--bg:#0d1117;--panel:#161b22;--line:#30363d;--tx:#c9d1d9;--dim:#8b949e;
--red:#f85149;--org:#d29922;--grn:#3fb950;--blu:#58a6ff;--pur:#bc8cff}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--tx);
font:14px/1.5 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif}
.wrap{max-width:1180px;margin:0 auto;padding:32px 24px 80px}
h1{font-size:28px;margin:0 0 4px}
h2{font-size:19px;margin:34px 0 12px;border-bottom:1px solid var(--line);padding-bottom:6px}
h3{font-size:15px;margin:18px 0 6px;color:var(--blu)}
.sub{color:var(--dim);margin-bottom:24px}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px}
.kpi{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:14px}
.kpi .n{font-size:24px;font-weight:600}
.kpi .l{color:var(--dim);font-size:12px;text-transform:uppercase;letter-spacing:.04em}
table{width:100%;border-collapse:collapse;background:var(--panel);
border:1px solid var(--line);border-radius:8px;overflow:hidden}
th,td{padding:7px 10px;text-align:left;border-bottom:1px solid var(--line);
font-size:13px;vertical-align:top}
th{background:#1f2630;color:var(--dim);font-weight:600;font-size:12px;
text-transform:uppercase;letter-spacing:.03em}
tr:last-child td{border-bottom:none}
code{background:#21262d;padding:1px 5px;border-radius:4px;font-size:12px}
.tag{display:inline-block;padding:1px 7px;border-radius:10px;font-size:11px;
border:1px solid var(--line);color:var(--dim);margin:1px}
.tag.red{color:var(--red);border-color:#6e2a2a}
.tag.org{color:var(--org);border-color:#6b4f1a}
.tag.grn{color:var(--grn);border-color:#2a5a35}
.card{background:var(--panel);border:1px solid var(--line);border-radius:8px;
padding:14px 16px;margin:12px 0}
.card h3{margin-top:0}
.meta{color:var(--dim);font-size:12px}
.risk{font-weight:700}
.r-hi{color:var(--red)}.r-md{color:var(--org)}.r-lo{color:var(--grn)}
.lbl{fill:var(--dim);font-size:11px;font-family:monospace}
.val{fill:var(--tx);font-size:11px;font-family:monospace}
.note{background:#1c2128;border-left:3px solid var(--org);padding:10px 14px;
margin:12px 0;color:var(--dim);font-size:13px}
"""


def esc(v):
    return html.escape(str(v))


def bars(items, color="#58a6ff", width=760):
    if not items:
        return "<p class='meta'>no data</p>"
    maxv = max(v for _, v in items) or 1
    h = len(items) * 24 + 8
    out = [f'<svg width="{width}" height="{h}" role="img">']
    for i, (label, v) in enumerate(items):
        y = i * 24 + 4
        w = int(v / maxv * 420)
        out.append(f'<text x="0" y="{y+13}" class="lbl">{esc(label)[:26]}</text>')
        out.append(f'<rect x="190" y="{y+2}" width="{max(1,w)}" height="16" '
                   f'rx="3" fill="{color}"/>')
        out.append(f'<text x="{196+w}" y="{y+14}" class="val">{v}</text>')
    out.append("</svg>")
    return "".join(out)


def risk_class(r):
    return "r-hi" if r >= 30 else "r-md" if r >= 18 else "r-lo"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--research", default="analysis/research.json")
    ap.add_argument("--metrics", default="analysis/ml_metrics.json")
    ap.add_argument("--note", default="", help="optional analyst note shown under the header")
    ap.add_argument("--outdir", default="analysis")
    ap.add_argument("--title", default="Weekly Velma Report")
    args = ap.parse_args()

    R = json.load(open(args.research))
    M = json.load(open(args.metrics)) if os.path.exists(args.metrics) else {}
    meta = R["meta"]
    D = R["dossiers"]
    start = datetime.datetime.fromisoformat(meta["start"])
    end = datetime.datetime.fromisoformat(meta["end"])
    flagged = [d for d in D if d["label"] != "background"]
    attacks = {k: sum(1 for d in D if d["label"] == k)
               for k in ("port_scan", "credential_attack", "flood", "beacon",
                         "enumeration", "outbound_anomaly")}

    L = []
    A = L.append
    A("<!doctype html><html><head><meta charset='utf-8'>")
    A(f"<title>{esc(args.title)}</title><style>{CSS}</style></head><body><div class='wrap'>")
    A(f"<h1>{esc(args.title)}</h1>")
    A(f"<div class='sub'>{esc(meta['source'])} &nbsp;·&nbsp; "
      f"{start:%Y-%m-%d %H:%M} → {end:%Y-%m-%d %H:%M} "
      f"({round((end-start).total_seconds()/3600,2)} h) &nbsp;·&nbsp; "
      f"generated {datetime.datetime.now():%Y-%m-%d %H:%M}</div>")
    if args.note:
        A(f"<div class='note'>{esc(args.note)}</div>")

    A("<div class='kpis'>")
    for n, l in [
        (f"{meta['sessions']:,}", "sessions"),
        (f"{meta['sources']:,}", "unique sources"),
        (f"{len(flagged):,}", "flagged sources"),
        (f"{attacks['port_scan']}", "scanners"),
        (f"{attacks['credential_attack']}", "credential attackers"),
        (f"{sum(d['bytes'] for d in D)/1e6:,.0f} MB", "observed bytes"),
    ]:
        A(f"<div class='kpi'><div class='n'>{n}</div><div class='l'>{l}</div></div>")
    A("</div>")

    A("<h2>1. Behaviour distribution</h2>")
    dist = [("background", sum(1 for d in D if d["label"] == "background"))] + \
           [(k, v) for k, v in attacks.items() if v]
    A(bars(sorted(dist, key=lambda x: -x[1]), "#58a6ff"))
    A("<div class='note'>Labels are produced by the rule-based profiler "
      "(weak supervision). They are the training signal, not ground truth — "
      "ground truth comes later from honeypot sessions and Threat logs.</div>")

    A("<h2>2. Top risk sources</h2><table><tr><th>Risk</th><th>Source</th>"
      "<th>Country</th><th>Class</th><th>Sessions</th><th>Ports</th>"
      "<th>Flags</th><th>First seen</th><th>Last seen</th></tr>")
    for d in D[:15]:
        tags = "".join(f"<span class='tag {'red' if f in ('mass_scan','wide_sweep','credential_attack','outbound_anomaly') else 'org'}'>{esc(f)}</span>"
                       for f in d["flags"])
        A(f"<tr><td class='risk {risk_class(d['risk'])}'>{d['risk']:.1f}</td>"
          f"<td><code>{esc(d['src'])}</code></td><td>{esc(d['country'])}</td>"
          f"<td>{esc(d['label'])}</td><td>{d['sessions']:,}</td>"
          f"<td>{d['uniq_dports']}</td><td>{tags}</td>"
          f"<td>{esc(d['first_seen'])}</td><td>{esc(d['last_seen'])}</td></tr>")
    A("</table>")

    A("<h2>3. Campaigns</h2>")
    A("<table><tr><th>Class</th><th>Service</th><th>Sources</th><th>Sessions</th>"
      "<th>Bytes</th><th>Examples</th></tr>")
    for c in R["campaigns"][:12]:
        A(f"<tr><td>{esc(c['label'])}</td><td>{esc(c['service'])}</td>"
          f"<td>{c['sources']}</td><td>{c['sessions']:,}</td>"
          f"<td>{c['bytes']/1e6:.1f} MB</td>"
          f"<td>{', '.join(esc(s) for s in c['examples'])}</td></tr>")
    A("</table>")

    A("<h3>Coordinated cadence (same port, same interval)</h3>")
    A("<table><tr><th>Port</th><th>Service</th><th>Interval band</th>"
      "<th>Sources</th><th>Examples</th></tr>")
    for c in R["coordinated"][:10]:
        A(f"<tr><td>{esc(c['dport'])}</td><td>{esc(c['service'])}</td>"
          f"<td>~{c['interval_band_s']}s</td><td>{c['sources']}</td>"
          f"<td>{', '.join(esc(s) for s in c['examples'])}</td></tr>")
    A("</table>")

    A("<h2>4. Source dossiers</h2>")
    for d in D[:10]:
        A("<div class='card'>")
        A(f"<h3><code>{esc(d['src'])}</code> &nbsp; "
          f"<span class='risk {risk_class(d['risk'])}'>risk {d['risk']:.1f}</span> "
          f"&nbsp; <span class='meta'>{esc(d['label'])} · {esc(d['country'])}</span></h3>")
        A(f"<div class='meta'>{esc(d['first_seen'])} → {esc(d['last_seen'])} "
          f"({d['duration_min']} min) · {d['sessions']:,} sessions · "
          f"{d['bytes']/1e6:.2f} MB · {d['uniq_dports']} ports · "
          f"entropy {d['port_entropy']} · peak {d['max_rate_60s']}/min · "
          f"{d['fast_ports_60s']} ports/60s</div>")
        A(f"<div class='meta'>top ports: "
          f"{', '.join(f'{esc(p)}({esc(d['top_port_service'])})' for p, _ in d['top_ports'][:6])}</div>")
        A(f"<div class='meta'>end reasons: "
          f"{', '.join(f'{esc(k)}={v}' for k, v in list(d['end_reasons'].items())[:5])}</div>")
        if d["chain"]:
            A(f"<div class='meta'>chain: "
              f"{' → '.join(esc(c['stage']) + ' @ ' + esc(c['first'][11:]) for c in d['chain'])}</div>")
        if d["beacons"]:
            b = d["beacons"][0]
            A(f"<div class='meta'>periodic: {esc(b['dst'])}:{esc(b['dport'])} "
              f"every {b['mean_s']}s (cv {b['cv']})</div>")
        A("<table><tr><th>time</th><th>dport</th><th>service</th><th>app</th>"
          "<th>action</th><th>bytes</th><th>end</th></tr>")
        for x in d["timeline"][:8]:
            A(f"<tr><td>{esc(x['t'])}</td><td>{esc(x['dport'])}</td>"
              f"<td>{esc(x['service'])}</td><td>{esc(x['app'])}</td>"
              f"<td>{esc(x['action'])}</td><td>{x['bytes']}</td>"
              f"<td>{esc(x['end'])}</td></tr>")
        A("</table></div>")

    if M:
        A("<h2>5. Machine learning results</h2>")
        b = M["binary_detector"]
        A("<table><tr><th>Model</th><th>Metric</th><th>Value</th></tr>")
        A(f"<tr><td>Binary detector (attack vs background)</td><td>precision</td><td>{b['precision']}</td></tr>")
        A(f"<tr><td></td><td>recall</td><td>{b['recall']}</td></tr>")
        A(f"<tr><td></td><td>f1</td><td>{b['f1']}</td></tr>")
        A(f"<tr><td></td><td>confusion</td><td>tp={b['tp']} fp={b['fp']} fn={b['fn']} tn={b['tn']}</td></tr>")
        A(f"<tr><td>Markov next-stage</td><td>accuracy</td><td>{M['markov_next_stage']['accuracy']}</td></tr>")
        A(f"<tr><td>Multi-class</td><td>macro F1</td><td>{M['multiclass']['macro_f1']}</td></tr>")
        A("</table>")
        A("<h3>Per-class performance</h3><table><tr><th>Class</th><th>Support</th>"
          "<th>Precision</th><th>Recall</th><th>F1</th></tr>")
        for c, v in M["multiclass"]["per_class"].items():
            A(f"<tr><td>{esc(c)}</td><td>{v['support']}</td><td>{v['precision']}</td>"
              f"<td>{v['recall']}</td><td>{v['f1']}</td></tr>")
        A("</table>")
        A("<h3>Top model weights</h3><table><tr><th>Feature</th><th>Weight</th></tr>")
        for w in M["top_weights"]:
            A(f"<tr><td><code>{esc(w['feature'])}</code></td><td>{w['weight']}</td></tr>")
        A("</table>")
        A(f"<div class='note'>{esc(M.get('caveat',''))}</div>")

    A("<h2>6. Indicators of compromise</h2><table><tr><th>Indicator</th>"
      "<th>Type</th><th>Class</th><th>Risk</th><th>Sessions</th></tr>")
    for d in D[:20]:
        if d["label"] == "background":
            continue
        A(f"<tr><td><code>{esc(d['src'])}</code></td><td>ipv4</td>"
          f"<td>{esc(d['label'])}</td><td>{d['risk']:.1f}</td>"
          f"<td>{d['sessions']:,}</td></tr>")
    A("</table>")

    A("<h2>7. Recommendations</h2><ul>")
    out = [d for d in D if "outbound_anomaly" in d.get("flags", [])]
    if out:
        o = max(out, key=lambda d: d["bytes"])
        dst = o["top_dst"][0][0] if o.get("top_dst") else "external host"
        A(f"<li>Investigate outbound flow <code>{esc(o['src'])} → {esc(dst)}</code> "
          "(largest outbound byte volume in the capture).</li>")
    else:
        A("<li>Review the largest outbound flows; no single flow crossed the "
          "outbound-anomaly threshold in this window.</li>")
    A("<li>Confirm whether T-Pot console access on <code>64297</code> was authorized.</li>")
    A("<li>Export <b>Threat logs</b> and <b>24 h+</b> of traffic to complete the "
      "exploit/malware rows of the correlation matrix.</li>")
    A("<li>Feed honeypot session data (Cowrie/Dionaea) as ground truth for the ML labels.</li>")
    A("<li>Restrict administrative ports to known source ranges.</li>")
    A("</ul>")

    A("<div class='note'>Sections 1-4 and 6 are generated from one PAN-OS traffic "
      "export. Threat logs and ACC-equivalent views are not yet wired in; when they "
      "are, the report gains exploitation, malware and blocked-activity sections.</div>")
    A("</div></body></html>")

    name = f"weekly-report-{start:%Y%m%d}-{end:%Y%m%d}.html"
    path = os.path.join(args.outdir, name)
    with open(path, "w") as fh:
        fh.write("".join(L))
    print("wrote", path, f"({len(''.join(L))/1024:.0f} KB)")


if __name__ == "__main__":
    main()
