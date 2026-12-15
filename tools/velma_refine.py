"""Shared per-source header, anomaly review cards and story list."""
import urllib.parse

import velma_charts as charts

esc = charts.esc

# key, label, url prefix
VIEWS = [("story", "Story", "/investigate/"), ("investigate", "Attack path", "/investigate/"),
         ("source", "Dossier", "/investigate/"), ("case", "Case file", "/investigate/")]

CSS = """
.srcnav{display:flex;flex-wrap:wrap;gap:4px;align-items:center;margin:-8px 0 20px;
padding:6px;background:#161d27f2;border:1px solid var(--line);border-radius:10px;
position:sticky;top:0;z-index:20;backdrop-filter:blur(6px)}
.srcnav b{font:600 14px ui-monospace,Menlo,monospace;margin:0 14px 0 8px}
.srcnav a{padding:6px 12px;border-radius:6px;color:var(--dim)}
.srcnav a:hover{background:#232d42;color:var(--tx);text-decoration:none}
.srcnav a.on{background:#2b3a5c;color:var(--tx);font-weight:600}
.srcnav .back{margin-left:auto}
.cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(290px,1fr));gap:12px;margin:12px 0}
.cards.four{grid-template-columns:repeat(auto-fit,minmax(200px,1fr))}
.tile{display:flex;flex-direction:column;gap:8px;background:var(--panel);color:var(--tx);
border:1px solid var(--line);border-radius:10px;padding:14px 16px;min-width:0}
a.tile:hover{border-color:var(--blu);text-decoration:none}
.tile[hidden]{display:none}
.tile .top{display:flex;justify-content:space-between;gap:8px;align-items:center}
.tile .ip{font:600 15px ui-monospace,Menlo,monospace}
.tile .why{font-weight:600}
.tile .facts{color:var(--dim);font-size:12px;display:flex;gap:14px;flex-wrap:wrap}
.vchips{display:flex;flex-wrap:wrap;gap:6px}
.vchip{border:1px solid var(--line);border-radius:12px;padding:2px 9px;font-size:12px;
color:var(--dim);overflow-wrap:anywhere}
.vmeter{height:6px;background:#232b39;border-radius:3px;overflow:hidden}
.vmeter i{display:block;height:100%;background:var(--blu)}
.vtools{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:10px 0}
.tablefind{margin:0 0 8px;min-width:240px}
.empty{border:1px dashed var(--line);border-radius:8px;padding:18px;color:var(--dim)}
"""

LIST_JS = """<script>
(function(){
var box=document.getElementById('cards'),q=document.getElementById('sq'),
m=document.getElementById('sm'),o=document.getElementById('so');
var cards=Array.prototype.slice.call(box.children);
function run(){
  var text=q.value.trim().toLowerCase(),shown=0;
  cards.slice().sort(function(a,b){return +b.dataset[o.value]-+a.dataset[o.value]})
    .forEach(function(c){box.appendChild(c);
      c.hidden=!((!m.value||c.dataset.motive===m.value)&&c.textContent.toLowerCase().indexOf(text)>=0);
      if(!c.hidden)shown++});
  document.getElementById('sn').textContent=shown+' of '+cards.length+' sources';
}
[q,m,o].forEach(function(e){e.addEventListener('input',run)});run();
})();
</script>"""


def link(prefix, ip):
    return prefix + urllib.parse.quote(ip)


def source_header(ip, current, available):
    """In-page navigation plus a way back, for the single consolidated source view."""
    quoted = urllib.parse.quote(ip)
    return (f"<nav class='srcnav' aria-label='On this page'><b>{esc(ip)}</b>"
            "<a href='#summary'>Summary</a>"
            "<a href='#path'>Attack path</a>"
            "<a href='#fingerprint'>Fingerprint</a>"
            "<a href='#details'>Evidence &amp; sessions</a>"
            f"<a href='/events?src={quoted}'>All sessions</a>"
            "<a class='back' href='/investigate'>All cases</a></nav>")


def meter(fraction, label):
    pct = max(0, min(100, round(fraction * 100)))
    return (f"<div class='vmeter' role='img' aria-label='{esc(label)} {pct}%'>"
            f"<i style='width:{pct}%'></i></div>")


def models(K):
    if not K:
        return ("<h1>Anomalies</h1><div class='empty'>No model data. Run the pipeline, or "
                "tools/pan_models.py.</div>")
    meta = K["meta"]
    b = ["<h1>Anomalies</h1>",
         f"<div class='sub'>{meta['sources']:,} sources ranked by Isolation Forest. Unusual "
         "does not mean malicious: treat this as a review queue.</div>",
         "<div class='vtools'><label for='minscore'>Minimum score</label>"
         "<input id='minscore' type='range' min='0' max='1' step='0.01' value='0'>"
         "<span class='meta' id='minout' aria-live='polite'></span></div><div class='cards'>"]
    for rank, a in enumerate(K["anomalies"], 1):
        chips = "".join(f"<span class='vchip'>{esc(x)}</span>" for x in a["unusual"])
        b.append(f"<a class='tile' data-score='{a['score']}' href='{esc(link('/investigate/', a['src']))}'>"
                 f"<div class='top'><span class='ip'>{esc(a['src'])}</span>"
                 f"<span class='meta'>#{rank}</span></div>"
                 f"<div class='facts'><span>score {a['score']:.2f}</span>"
                 f"<span>rule label: {esc(a['rule_label'])}</span></div>"
                 f"{meter(a['score'], 'anomaly score')}<div class='vchips'>{chips}</div></a>")
    b.append("</div><h2>Random Forest vs logistic regression</h2>")
    if not K["comparison"]:
        b.append("<div class='empty'>Not enough sources in both classes to evaluate.</div>")
        return "".join(b) + charts.interactive()
    b.append(f"<div class='note'>{meta['folds']}-fold cross-validation on weak labels. The "
             "labels come from rules that use similar features, so these scores show "
             "agreement with the rules, not real detection accuracy."
             + (" This dataset is too small to compare models." if meta["sources"] < 200
                else "") + "</div>")
    b.append("<table><tr><th>Model</th><th>Precision</th><th>Recall</th><th>F1</th>"
             "<th>ROC-AUC</th><th>False positives</th><th>Missed</th></tr>")
    for key, name in (("random_forest", "Random Forest"), ("logistic", "Logistic regression")):
        m = K["comparison"][key]
        b.append(f"<tr><td>{name}</td><td>{m['precision']:.3f}</td><td>{m['recall']:.3f}</td>"
                 f"<td>{m['f1']:.3f}</td><td>{m['roc_auc']:.3f}</td>"
                 f"<td>{m['fp']}</td><td>{m['fn']}</td></tr>")
    b.append("</table><h2>What the Random Forest relies on</h2><div class='cards'>")
    top = max((v for _, v in K["importance"]), default=1) or 1
    for name, value in K["importance"]:
        b.append(f"<div class='tile'><div class='top'><span>{esc(name)}</span>"
                 f"<span class='meta'>{value:.0%}</span></div>{meter(value / top, name)}</div>")
    return "".join(b) + "</div>" + charts.interactive()
