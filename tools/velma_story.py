"""Attack story pages: icons, zoomable graph and replay."""
import json
import urllib.parse

import velma_charts as charts
import velma_refine as refine

esc = charts.esc

# Original 24px line icons.
PATHS = {
    "scan": "<circle cx='10' cy='10' r='6'/><path d='M15 15l6 6'/>",
    "login": "<rect x='5' y='10' width='14' height='10' rx='2'/><path d='M8 10V7a4 4 0 018 0v3'/>",
    "web": "<rect x='3' y='5' width='18' height='14' rx='2'/><path d='M3 9h18'/>",
    "voip": "<path d='M6 4h4l1 5-3 2a12 12 0 005 5l2-3 5 1v4C11 19 5 13 4 6z'/>",
    "outbound": "<path d='M6 18L18 6M9 6h9v9'/>",
    "probe": "<circle cx='12' cy='12' r='8'/><circle cx='12' cy='12' r='2'/>",
    "stop": "<rect x='6' y='6' width='12' height='12' rx='2'/>",
}
NAMES = {"scan": "Port scan", "login": "Login attempts", "web": "Web requests",
         "voip": "VoIP requests", "outbound": "Outbound connections",
         "probe": "Service probe", "stop": "Activity ends"}


def icon(kind):
    return (f"<svg class='ico' viewBox='0 0 24 24' aria-hidden='true'>"
            f"{PATHS.get(kind, PATHS['probe'])}</svg>")


CSS = """<style>
.ico{width:20px;height:20px;fill:none;stroke:currentColor;stroke-width:1.8;
stroke-linecap:round;stroke-linejoin:round;flex:none;vertical-align:-4px}
.story{list-style:none;padding:0;margin:0}
.story li{display:grid;grid-template-columns:34px 150px minmax(0,1fr);gap:10px;padding:10px 0;
border-bottom:1px solid var(--line);cursor:pointer}
.story li:hover,.story li.on{background:#232d42}
.story li{position:relative}
.story li::before{content:'';position:absolute;left:16px;top:0;bottom:0;width:2px;background:var(--line)}
.story li:first-child::before{top:18px}.story li:last-child::before{bottom:auto;height:18px}
.story li>.ico{position:relative;background:var(--bg);border-radius:50%;padding:3px;width:28px;height:28px;
margin:-4px 0 0 3px!important}
.story .vchips{margin-top:6px}
.story li .ico{color:var(--blu);margin-left:6px}
#plot{width:100%;height:340px;display:block;background:var(--panel);border:1px solid var(--line);
border-radius:8px;cursor:crosshair;touch-action:none}
#plot text{fill:var(--dim);font-size:11px}
.motive{font-size:20px;font-weight:600;margin:4px 0}
.pctl{display:flex;gap:8px;align-items:center;margin:8px 0}
</style>"""

JS = r"""
(function(){
var D=JSON.parse(document.getElementById('d').textContent),P=D.points,svg=document.getElementById('plot');
var lo=D.first,hi=Math.max(D.last,D.first+60),a=lo,b=hi,drag=null,timer=null;
var NS='http://www.w3.org/2000/svg',info=document.getElementById('pinfo');
var ports=P.map(function(p){return p[1]}),top=Math.max.apply(null,ports)||1;
function el(n,at,txt){var e=document.createElementNS(NS,n);for(var k in at)e.setAttribute(k,at[k]);
  if(txt!==undefined)e.textContent=txt;svg.appendChild(e);return e}
function clock(t){return new Date(t*1000).toISOString().slice(5,19).replace('T',' ')}
function W(){return svg.clientWidth}
function X(t){return 56+(W()-72)*(t-a)/Math.max(b-a,1)}
// log scale: low service ports and high ports both stay readable
function Y(p){return 306-286*Math.log(p+1)/Math.log(top+1)}
function T(px){return a+(b-a)*Math.min(1,Math.max(0,(px-56)/(W()-72)))}
function draw(){
  svg.textContent='';
  [0,22,80,443,3389,5900,65535].forEach(function(p){if(p>top)return;
    el('line',{x1:56,x2:W()-16,y1:Y(p),y2:Y(p),stroke:'#2c3444'});el('text',{x:48,y:Y(p)+4,'text-anchor':'end'},p)});
  var n=0;
  P.forEach(function(p){if(p[0]<a||p[0]>b)return;n++;
    var c=el('circle',{cx:X(p[0]),cy:Y(p[1]),r:4,fill:'#7aa7ff','fill-opacity':.75});
    c.addEventListener('pointerenter',function(){info.textContent=clock(p[0])+' UTC · port '+p[1]+' · '+p[2]+' bytes'})});
  el('text',{x:56,y:330},clock(a));el('text',{x:W()-16,y:330,'text-anchor':'end'},clock(b));
  el('text',{x:8,y:14},'port');
  document.getElementById('pcount').textContent=n+' points in view';
}
function pos(e){return e.clientX-svg.getBoundingClientRect().left}
svg.addEventListener('pointerdown',function(e){drag=pos(e);svg.setPointerCapture(e.pointerId)});
svg.addEventListener('pointerup',function(e){var x=pos(e);
  if(drag!==null&&Math.abs(x-drag)>8){var s=T(Math.min(x,drag)),t=T(Math.max(x,drag));a=s;b=Math.max(t,s+1);draw()}
  drag=null});
function reset(){clearInterval(timer);timer=null;a=lo;b=hi;draw()}
document.getElementById('preset').addEventListener('click',reset);
document.getElementById('pplay').addEventListener('click',function(){
  clearInterval(timer);a=lo;var i=0;
  timer=setInterval(function(){i++;b=lo+(hi-lo)*i/60;draw();if(i>=60){clearInterval(timer);b=hi;draw()}},100)});
document.querySelectorAll('.story li[data-a]').forEach(function(li){
  function go(){clearInterval(timer);a=+li.dataset.a-2;b=+li.dataset.b+2;draw();
    document.querySelectorAll('.story li').forEach(function(x){x.classList.toggle('on',x===li)})}
  li.addEventListener('click',go);li.addEventListener('keydown',function(e){if(e.key==='Enter')go()})});
addEventListener('resize',draw);draw();
})();
"""


def index(S):
    if not S:
        return ("<h1>Attack stories</h1><div class='empty'>No stories yet. Run the pipeline, "
                "or tools/pan_story.py.</div>")
    ordered = sorted(S["sources"].items(), key=lambda x: (-len(x[1]["categories"]),
                                                          -x[1]["sessions"]))[:300]
    motives = "".join(f"<option>{esc(m)}</option>"
                      for m in sorted({s["motive"] for _, s in ordered}))
    b = [CSS, "<h1>Attack stories</h1><div class='sub'>Pick a source to follow it from its "
         "first request to its last.</div><div class='vtools'>"
         "<input id='sq' type='search' placeholder='Search IP or motive' aria-label='Search'>"
         f"<select id='sm' aria-label='Motive'><option value=''>All motives</option>{motives}"
         "</select><select id='so' aria-label='Sort by'><option value='rank'>Most evidence first"
         "</option><option value='sessions'>Most sessions</option><option value='ports'>Most ports"
         "</option><option value='unusual'>Most unusual</option></select>"
         "<span class='meta' id='sn' aria-live='polite'></span></div><div class='cards' id='cards'>"]
    for n, (src, s) in enumerate(ordered):
        kinds = list(dict.fromkeys(c["kind"] for c in s["chapters"]))
        icons = "".join(f"<span title='{NAMES[k]}'>{icon(k)}</span> " for k in kinds)
        chips = "".join(f"<span class='vchip'>{NAMES[k]}</span>" for k in kinds)
        b.append(f"<a class='tile' href='/investigate/{urllib.parse.quote(src)}' "
                 f"data-motive='{esc(s['motive'])}' data-rank='{len(ordered) - n}' "
                 f"data-sessions='{s['sessions']}' data-ports='{s['ports']}' "
                 f"data-unusual='{s['unusual']}'><div class='top'><span class='ip'>{esc(src)}</span>"
                 f"<span>{icons}</span></div><div class='why'>{esc(s['motive'])}</div>"
                 f"<div class='vchips'>{chips}</div><div class='facts'><span>sessions "
                 f"{s['sessions']:,}</span><span>ports {s['ports']:,}</span>"
                 f"<span>confidence {esc(s['confidence'])}</span></div></a>")
    b.append("</div>")
    if len(S["sources"]) > len(ordered):
        b.append(f"<p class='meta'>Showing {len(ordered)} of {len(S['sources']):,} sources.</p>")
    b.append("<h2>Attacks from the same IP range</h2>")
    if S["ip_ranges"]:
        b.append("<table><tr><th>Network</th><th>Sources</th><th>Sessions</th><th>Motives</th></tr>")
        for r in S["ip_ranges"][:50]:
            links = ", ".join(f"<a href='/investigate/{urllib.parse.quote(x)}'>{esc(x)}</a>"
                              for x in r["sources"][:8])
            b.append(f"<tr><td class='mono'>{esc(r['network'])}</td><td>{len(r['sources'])}: "
                     f"{links}</td><td>{r['sessions']:,}</td>"
                     f"<td>{esc(', '.join(r['motives']))}</td></tr>")
        b.append("</table><p class='meta'>Sharing a network does not prove the same operator.</p>")
    else:
        b.append("<p class='meta'>No network has three or more sources.</p>")
    b.append("<h2>How reliable each ML type is</h2><table><tr><th>Type</th><th>Examples</th>"
             "<th>Precision</th><th>Recall</th></tr>")
    for cls, q in S["ml_quality"].items():
        nums = (f"<td>{q['precision']:.2f}</td><td>{q['recall']:.2f}</td>" if q["tested"]
                else "<td colspan='2'>too few examples to test</td>")
        b.append(f"<tr><td>{esc(cls)}</td><td>{q['examples']}</td>{nums}</tr>")
    b.append("</table><p class='meta'>Measured against rule-derived labels, not confirmed "
             "attacks.</p>")
    return "".join(b) + refine.LIST_JS


def ml_text(ml):
    if ml["kind"] == "unsure":
        return "Unsure (no reliable match)"
    return f"{esc(ml['kind'].replace('_', ' '))} ({ml['p']:.0%})"


def lasted(seconds):
    if seconds < 90:
        return f"{seconds} s"
    return f"{seconds / 60:.0f} min" if seconds < 5400 else f"{seconds / 3600:.1f} h"


def story(S, src):
    s = (S or {}).get("sources", {}).get(src)
    if not s:
        return None
    figures = [(f"{s['sessions']:,}", "sessions"), (f"{s['ports']:,}", "ports"),
               (f"{s['targets']:,}", "targets"),
               (f"{(s['last'] - s['first']) / 60:.0f} min", "first to last")]
    level = {"low": 1 / 3, "medium": 2 / 3, "high": 1}.get(s["confidence"], 0)
    b = [CSS, f"<h1>{esc(s['motive'])}</h1><div class='sub'>Likely motive for {esc(src)}, "
         "inferred from log metadata. It is not proof of intent.</div><div class='cards four'>"
         f"<div class='tile'><span class='meta'>Evidence</span><span class='why'>"
         f"{esc(s['evidence'])}</span></div>"
         f"<div class='tile'><span class='meta'>Confidence</span><span class='why'>"
         f"{esc(s['confidence'])}</span>{refine.meter(level, 'confidence')}</div>"
         f"<div class='tile'><span class='meta'>Unusualness (0 to 1)</span><span class='why'>"
         f"{s['unusual']:.2f}</span>{refine.meter(s['unusual'], 'unusualness')}</div>"
         f"<div class='tile'><span class='meta'>Machine learning</span><span class='why'>"
         f"{ml_text(s['ml'])}</span></div></div><div class='figures'>",
         "".join(f"<div><b>{n}</b><span>{t}</span></div>" for n, t in figures),
         "</div><h2>Every request over time</h2><div class='pctl'>"
         "<button class='btn' id='pplay' type='button'>Replay</button>"
         "<button class='btn ghost' id='preset' type='button'>Show all</button>"
         "<span class='meta' id='pcount'></span><span class='meta' id='pinfo' aria-live='polite'>"
         "Drag across the graph to zoom.</span></div><svg id='plot' role='img' "
         "aria-label='Destination port of each session over time'></svg>",
         "<h2>First request to last, in order</h2><ol class='story'>"]
    shown = s["chapters"][:100]
    for c in shown:
        b.append(f"<li tabindex='0' data-a='{c['start']}' data-b='{c['end']}'>{icon(c['kind'])}"
                 f"<span class='meta'>{charts.when(c['start'], '%m-%d %H:%M:%S')} UTC</span>"
                 f"<span><b>{NAMES[c['kind']]}</b> <span class='meta'>lasted {lasted(c['end'] - c['start'])}"
                 f"</span><span class='vchips'><span class='vchip'>sessions {c['sessions']:,}</span>"
                 + "".join(f"<span class='vchip'>port {esc(p)}</span>" for p in c["ports"])
                 + "</span></span></li>")
    b.append(f"<li>{icon('stop')}<span class='meta'>{charts.when(s['last'], '%m-%d %H:%M:%S')} "
             f"UTC</span><span><b>Activity ends</b>: {esc(s['ended'])}. Logs do not show "
             "whether any attempt succeeded.</span></li></ol>")
    if len(s["chapters"]) > 100:
        b.append(f"<p class='meta'>Showing 100 of {len(s['chapters']):,} steps.</p>")
    b.append("<h2>Port ranges touched</h2><div class='vchips'>"
             + ("".join(f"<span class='vchip mono'>{esc(x)}</span>" for x in s["port_ranges"])
                or "<span class='meta'>none</span>")
             + ("<span class='vchip'>and more</span>" if s["range_count"] > 40 else "")
             + "</div>")
    data = json.dumps({k: s[k] for k in ("first", "last", "points")}).replace("<", "\\u003c")
    b.append(f"<script type='application/json' id='d'>{data}</script><script>{JS}</script>")
    return "".join(b)
