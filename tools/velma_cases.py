"""Investigation workspace: case queue, attack playback and case file."""
import collections
import datetime
import json
import math
import urllib.parse

import velma_charts as charts

esc = charts.esc

KINDS = {"auth": "Login attack", "scan": "Scanner", "beacon": "Beacon",
         "console": "Console use", "outbound": "Outbound", "flood": "Flood",
         "probe": "Probe"}


def kind_of(verdict):
    v = verdict.lower()
    for words, key in ((("crawler", "scanner"), "scan"), (("beacon",), "beacon"),
                       (("credential", "exploit"), "auth"),
                       (("console", "interactive"), "console"),
                       (("outbound",), "outbound"), (("flood", "sip"), "flood")):
        if any(w in v for w in words):
            return key
    return "probe"


def log_offset(case, rows):
    """Seconds to add so times read as they were logged.

    Epoch values depend on the time zone of the machine that built events.json;
    the behaviour data keeps the wall-clock text, so align to that.
    """
    try:
        h, m, s = (int(x) for x in case["first"][-8:].split(":"))
    except (KeyError, ValueError):
        return 0
    seen = datetime.datetime.fromtimestamp(min(r[0] for r in rows))
    diff = (h * 3600 + m * 60 + s) - (seen.hour * 3600 + seen.minute * 60 + seen.second)
    return (diff + 43200) % 86400 - 43200


def shifted(rows, offset):
    return [[r[0] + offset, *r[1:]] for r in rows]


def clock(ts, seconds=False):
    return datetime.datetime.fromtimestamp(ts).strftime("%H:%M:%S" if seconds else "%H:%M")


def histogram(rows, start, end, n):
    out = [0] * n
    width = max(end - start, 1) / n
    for r in rows:
        out[min(n - 1, max(0, int((r[0] - start) / width)))] += 1
    return out


def duration(seconds):
    if seconds < 90:
        return f"{seconds:.0f} s"
    return f"{seconds / 60:.0f} min" if seconds < 5400 else f"{seconds / 3600:.1f} h"


def volume(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


def stat(value, label):
    return f"<div><b>{esc(str(value))}</b><span>{esc(label)}</span></div>"


CSS = """<style>
.iv{--hot:#d95926}
.ivbar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:14px 0}
.ivbar input,.ivbar select{background:var(--panel);border:1px solid var(--line);color:var(--tx);
border-radius:8px;padding:8px 12px;font:inherit}
.ivbar input{min-width:230px}
.seg{display:flex;flex-wrap:wrap;gap:2px;background:var(--panel);border:1px solid var(--line);
border-radius:10px;padding:3px}
.iv button{font:inherit;color:var(--tx);cursor:pointer}
.seg button{background:none;border:0;border-radius:7px;padding:5px 11px;color:var(--dim)}
.seg button.on{background:#2b3a5c;color:var(--tx)}
.queue{display:grid;grid-template-columns:minmax(0,1fr) 340px;gap:20px;align-items:start}
.axis,.row{display:grid;grid-template-columns:210px minmax(0,1fr) 70px;gap:16px;align-items:center}
.axis{padding:0 14px 6px;color:var(--dim);font-size:12px}
.axis .ends{display:flex;justify-content:space-between}
.row{width:100%;text-align:left;background:var(--panel);border:1px solid transparent;
border-radius:10px;padding:10px 14px;margin-bottom:6px}
.row:hover{border-color:var(--line)}
.row.on{border-color:var(--blu);background:#212b3f}
.row[hidden],.peek[hidden]{display:none}
.row b{display:block;font:600 14px ui-monospace,Menlo,monospace}
.row small{display:block;color:var(--dim);font-size:12px}
.strip{width:100%;height:34px;display:block}
.strip rect{fill:var(--blu)}.row.on .strip rect{fill:var(--hot)}
.strip line{stroke:var(--line)}
.score{text-align:right}.score b{font-size:19px;font-family:inherit}
.peek{position:sticky;top:16px;background:var(--panel);border:1px solid var(--line);
border-radius:14px;padding:18px}
.peek h2{margin:0;font:600 20px ui-monospace,Menlo,monospace}
.verdict{display:block;font-size:16px;font-weight:600;margin:10px 0 2px}
.nums{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin:16px 0}
.nums b{display:block;font-size:20px;font-weight:600;line-height:1.2}
.nums span,.band span{color:var(--dim);font-size:12px}
.why{margin:0;padding:0;list-style:none}
.why li{border-top:1px solid var(--line);padding:8px 0;font-size:13px;overflow-wrap:anywhere}
.go{display:flex;gap:8px;flex-wrap:wrap;margin-top:14px}
.go a,.ctl button{border:1px solid var(--line);border-radius:8px;padding:8px 14px;
color:var(--tx);background:#232d42}
.go a:hover,.ctl button:hover{border-color:var(--blu);text-decoration:none}
.go a.main-act{background:var(--blu);border-color:var(--blu);color:#0c0f15;font-weight:600;
margin:0}
.lede{display:flex;flex-wrap:wrap;gap:18px 48px;justify-content:space-between;
align-items:flex-end;margin-bottom:18px}
.lede h1{margin:0;max-width:640px}.lede h1::first-letter,.verdict::first-letter{text-transform:uppercase}
.lede .sub{margin:4px 0 0}
.band{display:flex;flex-wrap:wrap;gap:12px 34px}
.band b{display:block;font-size:22px;font-weight:600;line-height:1.2}
.stage{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:14px}
.stage svg{width:100%;display:block;cursor:crosshair}
.stage text{fill:var(--dim);font-size:11px}
.stage .grid{stroke:var(--line)}
.stage .bar{fill:var(--blu)}.stage .dot{fill:var(--blu);opacity:.7}
.stage .bar.in,.stage .dot.in{fill:var(--hot);opacity:1}
.stage .later{opacity:.12}
.stage .span{fill:var(--hot);opacity:.1}
.stage .head{stroke:var(--tx);stroke-width:1.5}
.ctl{display:flex;gap:8px;align-items:center;margin-bottom:10px;flex-wrap:wrap}
.ctl input{flex:1;min-width:140px;accent-color:var(--blu)}
.ctl output{font:600 15px ui-monospace,Menlo,monospace;min-width:72px;text-align:right}
.walk{display:grid;grid-template-columns:270px minmax(0,1fr);gap:20px;margin-top:20px}
.chapters{margin:0;padding:0;list-style:none}
.chapters button{display:block;width:100%;text-align:left;background:none;border:0;
border-left:2px solid var(--line);padding:10px 14px}
.chapters button:hover{background:var(--panel)}
.chapters button.on{border-left-color:var(--hot);background:var(--panel)}
.chapters b{display:block}.chapters span{color:var(--dim);font-size:12px}
.detail{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:18px;
min-width:0}
.detail h2{margin:0}
.scroll{overflow-x:auto}
.samples td,.samples th{font-size:12px}
.split{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:16px}
.box{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:16px 18px;
min-width:0}
.box h2{margin:0 0 10px}
.box table{border:0;background:none}
.facts-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(200px,1fr));gap:14px}
.facts-grid b{display:block;font-weight:600;overflow-wrap:anywhere}
.facts-grid span{color:var(--dim);font-size:12px}
.phase{display:grid;grid-template-columns:130px minmax(0,1fr);gap:16px;padding:12px 0;
border-top:1px solid var(--line)}
.share{height:6px;background:#232b39;border-radius:3px;margin:8px 0;overflow:hidden}
.share i{display:block;height:100%;background:var(--blu)}
@media(max-width:1100px){.queue{grid-template-columns:1fr}.peek{position:static;margin:0 0 12px}
.walk{grid-template-columns:1fr}}
@media(max-width:600px){.axis{display:none}.row{grid-template-columns:minmax(0,1fr) 50px}
.row .strip{grid-column:1/-1;order:3}.phase{grid-template-columns:1fr}
.ivbar input{min-width:0;width:100%}}
</style>"""

QUEUE_JS = """<script>
(function(){
var rows=[].slice.call(document.querySelectorAll('.row')),
peeks=[].slice.call(document.querySelectorAll('.peek')),
btns=[].slice.call(document.querySelectorAll('.seg button')),
q=document.getElementById('caseq'),order=document.getElementById('caseo'),
list=document.getElementById('caselist'),kind='all';
var side=document.getElementById('peeks'),narrow=matchMedia('(max-width:1100px)');
function place(){peeks.forEach(function(p){side.appendChild(p)});
  var on=document.querySelector('.row.on');
  if(on&&narrow.matches)on.after(document.getElementById(on.dataset.peek))}
narrow.addEventListener('change',place);
function pick(r){rows.forEach(function(x){x.classList.toggle('on',x===r);
  x.setAttribute('aria-pressed',x===r)});
  peeks.forEach(function(p){p.hidden=!r||p.id!==r.dataset.peek});place()}
function run(){
  var text=q.value.trim().toLowerCase(),shown=[];
  rows.slice().sort(function(a,b){return order.value==='first'?a.dataset.first-b.dataset.first
    :b.dataset[order.value]-a.dataset[order.value]}).forEach(function(r){
    list.appendChild(r);
    r.hidden=!((kind==='all'||r.dataset.kind===kind)&&r.dataset.search.indexOf(text)>=0);
    if(!r.hidden)shown.push(r)});
  document.getElementById('casecount').textContent=shown.length+' of '+rows.length+' cases';
  var on=shown.filter(function(r){return r.classList.contains('on')})[0];
  pick(on||shown[0]);
}
rows.forEach(function(r){r.addEventListener('click',function(){pick(r)});
  r.addEventListener('dblclick',function(){location.href=r.dataset.href})});
btns.forEach(function(b){b.addEventListener('click',function(){kind=b.dataset.kind;
  btns.forEach(function(x){x.classList.toggle('on',x===b)});run()})});
q.addEventListener('input',run);order.addEventListener('change',run);run();
})();
</script>"""


def strip(counts, tip):
    peak = max(counts) or 1
    bars = "".join(
        f"<rect x='{i * 4}' y='{34 - max(2, 32 * n / peak):.1f}' width='3' "
        f"height='{max(2, 32 * n / peak):.1f}'/>" for i, n in enumerate(counts) if n)
    return (f"<svg class='strip' viewBox='0 0 {len(counts) * 4} 34' preserveAspectRatio='none' "
            f"role='img' aria-label='{esc(tip)}'><title>{esc(tip)}</title>"
            f"<line x1='0' x2='{len(counts) * 4}' y1='33.5' y2='33.5'/>{bars}</svg>")


def index(B, events):
    cases = [c for c in (B or {}).get("cases", []) if not c["verdict"].startswith("background")]
    if not cases:
        return (CSS + "<h1>Cases</h1><div class='empty'>No flagged cases in this data.</div>")
    cases.sort(key=lambda c: (-c["risk"], -c["automation_score"], -c["sessions"]))
    offset = next((log_offset(c, events[c["src"]]) for c in cases if events.get(c["src"])), 0)
    series = {c["src"]: shifted(events.get(c["src"]) or [], offset) for c in cases}
    times = [r[0] for rows in series.values() for r in rows]
    start, end = (min(times), max(times)) if times else (0, 1)
    slots = 90
    step = duration(max(end - start, 1) / slots)
    kinds = collections.Counter(kind_of(c["verdict"]) for c in cases)
    seg = f"<button class='on' data-kind='all'>All {len(cases)}</button>" + "".join(
        f"<button data-kind='{k}'>{KINDS[k]} {kinds[k]}</button>" for k in KINDS if kinds[k])
    rows_html, peeks = [], []
    for i, c in enumerate(cases):
        src, kind = c["src"], kind_of(c["verdict"])
        rows = series[src]
        first = min((r[0] for r in rows), default=start)
        search = " ".join([src, c["country"] or "", c["verdict"], c["label"]]).lower()
        tip = (f"{src}: {c['sessions']:,} sessions, {c['first']} to {c['last']}, "
               f"bars of {step}")
        url = "/investigate/" + urllib.parse.quote(src)
        rows_html.append(
            f"<button type='button' class='row' data-peek='peek{i}' data-href='{esc(url)}' "
            f"data-kind='{kind}' data-search='{esc(search)}' data-auto='{c['automation_score']}' "
            f"data-risk='{c['risk']}' data-sessions='{c['sessions']}' data-first='{first:.0f}'>"
            f"<span><b>{esc(src)}</b><small>{KINDS[kind]}, {esc(c['country'] or 'unknown')}"
            f"</small></span>{strip(histogram(rows, start, end, slots), tip)}"
            f"<span class='score'><b>{c['risk']:g}</b><small>risk</small></span></button>")
        peeks.append(
            f"<section class='peek' id='peek{i}' hidden><h2>{esc(src)}</h2>"
            f"<div class='verdict'>{esc(c['verdict'])}</div>"
            f"<div class='meta'>{esc(c['confidence'])} confidence, inferred from traffic "
            f"metadata</div><div class='nums'>"
            + "".join(f"<div><b>{v}</b><span>{label}</span></div>" for v, label in (
                (f"{c['sessions']:,}", "sessions"), (duration(c["span_s"]), "first to last"),
                (f"{c['features']['uniq_ports']:,}", "ports touched"),
                (f"{c['automation_score']}/100", "automation score")))
            + "</div><ul class='why'>"
            + "".join(f"<li>{esc(x)}</li>" for x in c["evidence"])
            + f"</ul><div class='go'><a class='main-act' href='{esc(url)}'>Play the attack</a>"
            f"<a href='/investigate/{urllib.parse.quote(src)}'>Case file</a></div></section>")
    day = datetime.datetime.fromtimestamp(start).strftime("%d %b %Y")
    return (CSS + "<div class='iv'><h1>Cases</h1>"
            "<div class='sub'>Every flagged source on one clock. Bars that line up happened "
            "at the same time.</div><div class='ivbar'>"
            "<input id='caseq' type='search' placeholder='Search IP, country or verdict' "
            "aria-label='Search cases'>"
            f"<div class='seg'>{seg}</div><select id='caseo' aria-label='Sort by'>"
            "<option value='risk'>Highest risk</option><option value='auto'>Most automated</option>"
            "<option value='sessions'>Most sessions</option>"
            "<option value='first'>Earliest first</option></select>"
            "<span class='meta' id='casecount' aria-live='polite'></span></div>"
            "<div class='queue'><div><div class='axis'><span>Source</span>"
            f"<span class='ends'><span>{day} {clock(start)}</span><span>sessions per {step}, "
            f"each row on its own scale</span><span>{clock(end)}</span></span><span></span></div>"
            f"<div id='caselist'>{''.join(rows_html)}</div></div><div id='peeks'>{''.join(peeks)}</div></div>"
            "</div>" + QUEUE_JS)


PLAY_JS = r"""<script>
(function(){
var D=JSON.parse(document.getElementById('play-data').textContent),NS='http://www.w3.org/2000/svg';
var svg=document.getElementById('plot'),range=document.getElementById('scrub'),
out=document.getElementById('now'),btn=document.getElementById('playbtn'),
detail=document.getElementById('detail'),
chapters=[].slice.call(document.querySelectorAll('.chapters button'));
var W=0,H=330,L=52,R=10,span=Math.max(1,D.t1-D.t0),sel=-1,now=D.t1,timer=null,
bars=[],dots=[],head,band;
function x(t){return L+(W-L-R)*(t-D.t0)/span}
function y(p){return 312-(312-128)*Math.log10(Math.max(1,p))/Math.log10(65535)}
function hms(t){return new Date((t+D.tz)*1000).toISOString().substr(11,8)}
function el(name,attrs,tip){var e=document.createElementNS(NS,name);
  for(var k in attrs)e.setAttribute(k,attrs[k]);
  if(tip){var s=document.createElementNS(NS,'title');s.textContent=tip;e.appendChild(s)}
  svg.appendChild(e);return e}
function label(text,px,py,anchor){el('text',{x:px,y:py,'text-anchor':anchor||'start'}).textContent=text}
function draw(){
  W=Math.max(320,svg.clientWidth);svg.setAttribute('viewBox','0 0 '+W+' '+H);
  svg.setAttribute('height',H);svg.textContent='';bars=[];dots=[];
  band=el('rect',{'class':'span',x:0,y:8,width:0,height:304});
  var n=D.counts.length,peak=Math.max.apply(null,D.counts)||1,w=(W-L-R)/n;
  label('sessions per '+D.step,L,16);label(peak,L-8,30,'end');label('0',L-8,94,'end');
  el('line',{'class':'grid',x1:L,x2:W-R,y1:90,y2:90});
  D.counts.forEach(function(c,i){var h=c?Math.max(2,62*c/peak):0,t=D.t0+span*i/n;
    bars.push([el('rect',{'class':'bar',x:L+i*w,y:90-h,width:Math.max(1,w-1),height:h},
      hms(t)+': '+c+' sessions'),t])});
  label('destination port (log scale)',L,114);
  [1,22,443,3389,65535].forEach(function(p){
    el('line',{'class':'grid',x1:L,x2:W-R,y1:y(p),y2:y(p)});
    label(p,L-8,y(p)+4,'end')});
  D.points.forEach(function(p){dots.push([el('circle',{'class':'dot',cx:x(p[0]),cy:y(p[1]),r:3},
    hms(p[0])+' port '+p[1]+' '+p[2]),p[0]])});
  label(hms(D.t0),L,327);label(hms(D.t1),W-R,327,'end');
  head=el('line',{'class':'head',x1:0,x2:0,y1:8,y2:312});
  paint();
}
function paint(){
  var s=sel<0?null:D.steps[sel];
  bars.concat(dots).forEach(function(m){var t=m[1];
    m[0].classList.toggle('later',t>now);
    m[0].classList.toggle('in',!!s&&t>=s.ts-(m[0].tagName==='rect'?span/D.counts.length:0)&&t<=s.te)});
  head.setAttribute('x1',x(now));head.setAttribute('x2',x(now));
  band.setAttribute('x',s?x(s.ts)-3:0);
  band.setAttribute('width',s?Math.max(6,x(s.te)-x(s.ts)+6):0);
  out.textContent=hms(now);range.value=Math.round(1000*(now-D.t0)/span);
}
function add(parent,name,text,cls){var e=document.createElement(name);
  if(text!==undefined)e.textContent=text;if(cls)e.className=cls;parent.appendChild(e);return e}
function show(i){
  sel=i;var s=D.steps[i];
  chapters.forEach(function(c,k){c.classList.toggle('on',k===i);
    c.setAttribute('aria-current',k===i?'step':'false')});
  detail.textContent='';
  add(detail,'h2',s.title);
  add(detail,'div',hms(s.ts)+(s.te>s.ts?' to '+hms(s.te):''),'meta');
  var nums=add(detail,'div',undefined,'band');nums.style.margin='14px 0';
  s.metrics.forEach(function(m){var d=add(nums,'div');add(d,'b',m[1]);add(d,'span',m[0])});
  var ul=add(detail,'ul',undefined,'why');s.facts.forEach(function(f){add(ul,'li',f)});
  if(s.samples.length){
    add(detail,'h3','Sample sessions');
    var t=add(add(detail,'div',undefined,'scroll'),'table',undefined,'samples'),h=add(t,'tr');
    ['Time','Port','App','Bytes','Ended by'].forEach(function(c){add(h,'th',c)});
    s.samples.forEach(function(r){var tr=add(t,'tr');
      [r.t,r.dport,r.app,r.bytes,r.end].forEach(function(c){add(tr,'td',c)})});
  }
}
function stop(){clearInterval(timer);timer=null;btn.textContent='Play'}
function stepAt(t){var k=0;D.steps.forEach(function(s,i){if(s.ts<=t)k=i});return k}
function jump(i){stop();show(i);now=D.steps[i].te;paint()}
chapters.forEach(function(c,i){c.addEventListener('click',function(){jump(i)})});
document.getElementById('prev').onclick=function(){jump(Math.max(0,sel-1))};
document.getElementById('next').onclick=function(){jump(Math.min(D.steps.length-1,sel+1))};
range.addEventListener('input',function(){stop();now=D.t0+span*range.value/1000;
  var k=stepAt(now);if(k!==sel)show(k);paint()});
btn.onclick=function(){
  if(timer){stop();return}
  if(now>=D.t1)now=D.t0;btn.textContent='Pause';
  timer=setInterval(function(){now=Math.min(D.t1,now+span/200);var k=stepAt(now);
    if(k!==sel)show(k);paint();if(now>=D.t1)stop()},60);
};
window.addEventListener('resize',draw);
show(0);draw();
})();
</script>"""


def path(case, story, rows, prediction=None):
    """Playback of one source. `rows` and `story` already use log time."""
    rows = sorted(rows)
    t0, t1 = rows[0][0], rows[-1][0]
    slots = 100
    every = max(1, math.ceil(len(rows) / 1500))
    steps = story["nodes"][1:]
    offset = datetime.datetime.fromtimestamp(t0).astimezone().utcoffset().total_seconds()
    data = {
        "t0": t0, "t1": t1, "tz": offset, "counts": histogram(rows, t0, t1, slots),
        "step": duration(max(t1 - t0, 1) / slots),
        "points": [[r[0], int(r[2]) if str(r[2]).isdigit() else 0, r[5] or ""]
                   for r in rows[::every]],
        "steps": [{k: s[k] for k in ("title", "ts", "te", "metrics", "facts", "samples")}
                  for s in steps],
    }
    chapters = "".join(
        f"<li><button type='button'><b>{i}. {esc(s['title'])}</b>"
        f"<span>{clock(s['ts'], True)}, {esc(s['sub'])}</span></button></li>"
        for i, s in enumerate(steps, 1))
    ml = ""
    if prediction:
        ml = (f" Machine learning class: {esc(prediction['predicted'].replace('_', ' '))} "
              f"(attack probability {prediction['p_attack']:.0%}).")
    sampled = f" The plot shows one session in {every}." if every > 1 else ""
    blob = json.dumps(data, separators=(",", ":"), default=str).replace("<", "\\u003c")
    return (CSS + "<div class='iv'><div class='lede'><div>"
            f"<h1>{esc(case['verdict'])}</h1><div class='sub'>{esc(case['src'])}, "
            f"{esc(case['country'] or 'unknown country')}. {esc(case['confidence'])} confidence, "
            f"inferred from traffic metadata.{ml}</div></div><div class='band'>"
            + stat(f"{case['sessions']:,}", "sessions")
            + stat(duration(case["span_s"]), "first to last")
            + stat(f"{case['risk']:g}", "risk")
            + "</div></div><div class='stage'><div class='ctl'>"
            "<button type='button' id='playbtn'>Play</button>"
            "<button type='button' id='prev'>Previous step</button>"
            "<button type='button' id='next'>Next step</button>"
            "<input id='scrub' type='range' min='0' max='1000' value='1000' "
            "aria-label='Position in time'><output id='now'></output></div>"
            "<svg id='plot' role='img' aria-label='Sessions over time and destination ports'>"
            f"</svg></div><div class='meta'>The highlighted part is the selected step."
            f"{sampled}</div><div class='walk'><ol class='chapters'>{chapters}</ol>"
            "<div class='detail' id='detail' aria-live='polite'></div></div></div>"
            f"<script id='play-data' type='application/json'>{blob}</script>" + PLAY_JS)


def sessions_table(title, events):
    body = "".join(
        f"<tr><td class='mono'>{esc(e['t'])}</td><td class='mono'>{esc(e['dport'])}</td>"
        f"<td>{esc(e['app'])}</td><td>{e['bytes']:,}</td><td>{e['elapsed']} s</td>"
        f"<td class='mono'>{esc(e['end'])}</td></tr>" for e in events)
    return (f"<div class='box'><h2>{title}</h2><div class='scroll'><table class='samples'>"
            "<tr><th>Time</th><th>Port</th><th>App</th><th>Bytes</th><th>Lasted</th>"
            f"<th>Ended by</th></tr>{body}</table></div></div>")


def casefile(case, prediction=None):
    f, src = case["features"], case["src"]
    quoted = urllib.parse.quote(src)
    b = [CSS, "<div class='iv'><div class='lede'><div>",
         f"<h1>{esc(case['verdict'])}</h1><div class='sub'>{esc(src)}, "
         f"{esc(case['country'] or 'unknown country')}, rule label {esc(case['label'])}. "
         f"{esc(case['confidence'])} confidence. A verdict is inferred from traffic metadata "
         "and is not proof.</div></div><div class='go'>"
         f"<a class='main-act' href='/investigate/{quoted}'>Play the attack</a>"
         f"<a href='/events?src={quoted}'>Raw sessions</a></div></div><div class='box'><div class='band'>",
         stat(f"{case['risk']:g}", "risk"),
         stat(f"{case['automation_score']}/100", "automation score"),
         stat(f"{case['sessions']:,}", "sessions"), stat(volume(case["bytes"]), "volume"),
         stat(duration(case["span_s"]), "first to last"),
         stat(f"{f['peak_sec']}/s", "peak rate"), "</div></div>",
         "<h2>Why this verdict</h2><div class='split'><div class='box'><ul class='why'>",
         "".join(f"<li>{esc(x)}</li>" for x in case["evidence"]), "</ul></div>"]
    if prediction:
        b.append("<div class='box'><h2>Machine learning view</h2><div class='verdict'>"
                 f"{esc(prediction['predicted'].replace('_', ' '))}</div><div class='meta'>"
                 f"Attack probability {prediction['p_attack']:.0%}, "
                 f"{esc(prediction['confidence'])} confidence. Trained on rule-derived labels."
                 f"</div><div class='go'><a href='/classification?q={quoted}'>Open classifier</a>"
                 "</div></div>")
    b.append("</div><h2>How it progressed</h2><div class='box'>")
    total = max(case["sessions"], 1)
    for p in f["phases"]:
        b.append(f"<div class='phase'><div class='mono'>{esc(p['start'])}<br>"
                 f"<span class='meta'>to {esc(p['end'])}</span></div><div>"
                 f"<b>{p['sessions']:,} sessions in {duration(p['seconds'])}</b>"
                 f"<div class='share' role='img' aria-label='{p['sessions'] / total:.0%} of "
                 f"sessions'><i style='width:{p['sessions'] / total:.0%}'></i></div>"
                 f"<div class='meta'>{p['rate']} per second. Top ports "
                 f"{esc(', '.join(p['ports']))}. Apps {esc(', '.join(p['apps']))}.</div></div></div>")
    if case.get("chain"):
        b.append("<div class='meta'>Stage order: " + ", then ".join(
            f"{esc(d['stage'].replace('_', ' '))} at {esc(d['first'][-8:])} ({d['n']})"
            for d in case["chain"]) + "</div>")
    b.append("</div><h2>Start and end</h2><div class='split'>"
             + sessions_table("First contact", f["first_events"])
             + sessions_table("Last seen", f["last_events"]) + "</div>")
    prints = [("distinct destination ports", f["uniq_ports"]),
              ("top port and its share", f"{f['top_port']} ({f['top_share']}%)"),
              ("port step sequentiality", f["sequential"]),
              ("median and mean gap", f"{f['iat_median']} s and {f['iat_mean']} s"),
              ("inter-arrival variation (CV)", f["iat_cv"]),
              ("mean session size", volume(f["bytes_mean"])),
              ("sessions with no bytes", f"{f['zero_pct']}%"),
              ("mean and longest session", f"{f['dur_mean']} s and {f['dur_max']} s"),
              ("protocol", f["proto"]),
              ("end reasons", ", ".join(f"{e} ({n:,})" for e, n in f["ends"]))]
    b.append("<h2>Fingerprint</h2><div class='box facts-grid'>"
             + "".join(f"<div><span>{esc(k)}</span><b>{esc(str(v))}</b></div>" for k, v in prints)
             + "</div></div>")
    return "".join(b)
