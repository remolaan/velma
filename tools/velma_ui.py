"""Console shell (sidebar and section tabs), home screen and attack trail."""
import collections

import velma_charts as charts
import velma_refine
import velma_trends

esc = charts.esc

# Five sections replace the old row of fifteen links. key, label, url
SECTIONS = [
    ("Triage", [("home", "Start here", "/"), ("overview", "Statistics", "/overview")]),
    ("Investigate", [("investigate", "Cases", "/investigate"),
                     ("sources", "Sources", "/sources"),
                     ("campaigns", "Campaigns", "/campaigns")]),
    ("Detections", [("correlation", "Correlation", "/correlation"),
                    ("trends", "Trends", "/trends"),
                    ("models", "Models", "/models"),
                    ("matrix", "Attack matrix", "/matrix")]),
    ("Sessions", [("events", "Session log", "/events")]),
    ("Reports", [("reports", "Reports", "/reports"),
                 ("classification", "Classifier", "/classification")]),
]

ICONS = {
    "Triage": "<path d='M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z'/>",
    "Investigate": "<circle cx='10' cy='10' r='6'/><path d='M15 15l6 6'/>",
    "Detections": "<path d='M12 3l8 3v6c0 5-4 8-8 9-4-1-8-4-8-9V6z'/>",
    "Sessions": "<path d='M5 6h14M5 12h14M5 18h9'/>",
    "Reports": "<path d='M6 3h9l4 4v14H6zM9 12h7M9 16h7'/>",
}

CSS = """
.side a svg{width:17px;height:17px;fill:none;stroke:currentColor;stroke-width:1.8;
margin-right:10px;vertical-align:-3px;flex:none}
.side a{white-space:nowrap}
:root{--bg:#11151d;--panel:#191f2a;--line:#2c3444;--tx:#e1e6ef;--dim:#98a3b6;--blu:#7aa7ff}
body{font-size:14px;font-family:"IBM Plex Sans","Segoe UI",system-ui,sans-serif}
.side{position:fixed;inset:0 auto 0 0;width:200px;background:#0c0f15;
border-right:1px solid var(--line);padding:20px 12px;display:flex;flex-direction:column;align-items:stretch;flex-wrap:nowrap;
max-width:none;margin:0;gap:2px}
.side .brand{font-size:19px;font-weight:700;color:var(--tx);padding:0 10px 18px}
.side a{color:var(--dim);padding:9px 10px;border-radius:6px;font-size:14px}
.side a:hover{color:var(--tx);text-decoration:none;background:var(--panel)}
.side a.on{color:var(--tx);background:#232d42;font-weight:600}
.side .ext{margin-top:auto;font-size:13px}
.main{margin-left:200px}
.tabs{display:flex;gap:22px;padding:0 28px;border-bottom:1px solid var(--line);overflow-x:auto}
.tabs a{color:var(--dim);padding:14px 0 11px;border-bottom:2px solid transparent;white-space:nowrap}
.tabs a.on{color:var(--tx);border-color:var(--blu)}
.tabs a:hover{text-decoration:none;color:var(--tx)}
.wrap{max-width:1280px;margin:0;padding:26px 28px 80px}
h1{font-size:26px;font-weight:600;letter-spacing:-.01em;margin-bottom:6px}
h2{font-size:16px;font-weight:600;border:0;margin:30px 0 10px;padding:0}
th{background:#202837;text-transform:none;letter-spacing:0;font-size:12px}
.kpi .l,.hunt-stat span,.metric span{text-transform:none;letter-spacing:0;font-size:12px}
.tablebox{max-height:430px;overflow:auto;border:1px solid var(--line);border-radius:8px}
.tablebox table{border:0;border-radius:0;overflow:visible}
.tablebox th{position:sticky;top:0;z-index:1}
details.how{margin:6px 0 12px;color:var(--dim)}details.how summary{cursor:pointer}
.bar{top:0!important;background:var(--bg)!important}
.drawer{top:16px}
:focus-visible{outline:2px solid var(--blu);outline-offset:2px}
.figures{display:flex;flex-wrap:wrap;gap:12px 44px;margin:18px 0 8px}
.figures b{display:block;font-size:28px;font-weight:600;line-height:1.1}
.figures span{color:var(--dim);font-size:13px}
.cases{border-top:1px solid var(--line)}
.case{display:grid;grid-template-columns:200px minmax(0,1fr) auto;gap:20px;align-items:center;
padding:14px 0;border-bottom:1px solid var(--line)}
.case .ip{font:600 15px ui-monospace,Menlo,monospace}
.case small{display:block;color:var(--dim);font-size:12px}
.trail{display:grid;grid-template-columns:repeat(6,minmax(0,1fr));margin:0;padding:0;list-style:none}
.trail li{position:relative;padding-top:20px;font-size:12px;color:#6f7b90;text-align:center}
.trail li::before{content:'';position:absolute;top:7px;left:0;right:0;height:2px;background:var(--line)}
.trail li::after{content:'';position:absolute;top:2px;left:calc(50% - 6px);width:8px;height:8px;
border-radius:50%;background:var(--bg);border:2px solid #465167}
.trail li.hit{color:var(--tx);font-weight:600}
.trail li.hit::after{background:#ff8a5c;border-color:#ff8a5c}
.trail li.unknown::after{border-style:dashed}
.steplist{display:flex;gap:8px;overflow-x:auto;padding:0 0 6px;margin:14px 0;list-style:none;counter-reset:step}
.steplist li{flex:1 0 150px;border-top:3px solid var(--blu);background:var(--panel);
padding:8px 10px;border-radius:0 0 6px 6px}
.steplist li{counter-increment:step}.steplist b::before{content:counter(step) ". "}
.steplist b{display:block}.steplist span{color:var(--dim);font-size:12px}
[hidden]{display:none!important}
/* global IP / case search */
.ipsearch{margin-left:auto;display:inline-flex;align-items:center;gap:8px;padding:6px 10px;
border:1px solid var(--line);border-radius:8px;background:#11151d;color:var(--dim);
font-size:13px;cursor:pointer;white-space:nowrap}
.ipsearch:hover{border-color:var(--blu);color:var(--tx);text-decoration:none}
.ipsearch svg{width:15px;height:15px;stroke:currentColor;fill:none;stroke-width:1.8;flex:none}
.ipsearch kbd{margin-left:6px}
.herosearch{display:flex;gap:8px;margin:16px 0 22px;max-width:720px}
.herosearch input{flex:1;min-width:0;padding:11px 14px;font-size:14px}
.herosearch button{background:#1f6feb22;color:var(--blu);
border:1px solid #1f6feb66;border-radius:7px;padding:10px 18px;font-size:14px;
cursor:pointer;white-space:nowrap}
.herosearch button:hover{background:#1f6feb33}
kbd{font:11px ui-monospace,Menlo,monospace;color:#8b949e;background:#11151d;
border:1px solid #2c3444;border-bottom-width:2px;border-radius:5px;padding:1px 5px}
body.cmd-open{overflow:hidden}
.cmd{position:fixed;inset:0;z-index:80;display:flex;align-items:flex-start;
justify-content:center;padding:8vh 16px 16px}
.cmd[hidden]{display:none}
.cmd-scrim{position:absolute;inset:0;background:#05070ac9;backdrop-filter:blur(4px)}
.cmd-box{position:relative;width:min(700px,100%);background:#141a24;
border:1px solid #354055;border-radius:14px;box-shadow:0 30px 90px #000b;
overflow:hidden;animation:cmdin .12s ease-out}
@keyframes cmdin{from{transform:translateY(-6px);opacity:.4}to{transform:none;opacity:1}}
.cmd-field{display:flex;align-items:center;gap:10px;padding:14px 16px;
border-bottom:1px solid var(--line)}
.cmd-field svg{width:19px;height:19px;stroke:var(--dim);fill:none;stroke-width:1.9;flex:none}
.cmd-field input{flex:1;min-width:0;border:0;background:transparent;padding:2px 0;
font-size:16px;color:var(--tx);outline:none}
.cmd-quick{display:flex;align-items:center;gap:8px;flex-wrap:wrap;padding:11px 16px;
border-bottom:1px solid var(--line);color:var(--dim);font-size:12px}
.cmd-quick button{background:#1b2330;border:1px solid var(--line);color:var(--dim);
border-radius:999px;padding:3px 10px;font-size:12px;cursor:pointer}
.cmd-quick button:hover{color:var(--tx);border-color:var(--blu)}
.cmd-results{max-height:min(58vh,470px);overflow:auto;padding:6px}
.cmd-item{display:grid;grid-template-columns:158px minmax(0,1fr) auto;gap:12px;
align-items:center;padding:9px 10px;border-radius:8px;color:var(--tx)}
.cmd-item:hover,.cmd-item.sel{background:#1f2b44;text-decoration:none}
.cmd-item .ci-ip{font:600 13px ui-monospace,Menlo,monospace;overflow:hidden;
text-overflow:ellipsis}
.cmd-item .ci-main{min-width:0}
.cmd-item .ci-verdict{display:block;font-size:13px;overflow:hidden;text-overflow:ellipsis;
white-space:nowrap}
.cmd-item .ci-meta{display:block;color:var(--dim);font-size:11px;margin-top:2px;
overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.cmd-item .ci-tag{font-size:10px;color:var(--blu);border:1px solid #1f6feb66;
border-radius:999px;padding:2px 8px;white-space:nowrap}
.cmd-empty{padding:18px 14px;color:var(--dim);font-size:13px}
.cmd-empty a{display:inline-block;margin-top:6px}
.cmd-foot{display:flex;gap:16px;align-items:center;padding:8px 14px;
border-top:1px solid var(--line);color:#6e7681;font-size:11px}
.cmd-foot #cmd-status{margin-left:auto}
@media(max-width:760px){
.cmd{padding:4vh 8px 8px}
.cmd-item{grid-template-columns:minmax(0,1fr) auto}
.cmd-item .ci-ip{grid-column:1;font-size:12px}
.cmd-item .ci-main{grid-column:1}
.cmd-item .ci-tag{grid-column:2;grid-row:1 / span 2}
.cmd-foot span:nth-child(-n+2){display:none}
}
.caserows{display:flex;flex-direction:column;gap:6px;margin-top:12px}
.caserow{display:grid;grid-template-columns:170px minmax(0,1fr) 140px 64px;
gap:12px;align-items:center;background:var(--panel);border:1px solid var(--line);
border-radius:8px;padding:10px 13px;color:var(--tx);font-size:13px}
.caserow:hover{border-color:var(--blu);text-decoration:none}
.cr-ip{font-weight:600}
.cr-verdict{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.cr-country{color:var(--dim);font-size:12px}
.cr-open{color:var(--blu);text-align:right;white-space:nowrap}
.casehints{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));
gap:12px;margin:8px 0 20px;max-width:920px}
.casehints>div{background:var(--panel);border:1px solid var(--line);border-radius:10px;
padding:12px 14px}
.casehints b{display:block;font-size:13px;margin-bottom:3px}
.casehints span{color:var(--dim);font-size:12px}
@media(max-width:760px){
.ipsearch{width:100%;margin:0;padding:0 0 8px}
.ipsearch input{flex:1;width:auto}
.caserow{grid-template-columns:minmax(0,1fr) auto}
.caserow .cr-verdict,.caserow .cr-country{display:none}}
.home-triage{display:flex;flex-direction:column;gap:8px}
.ht-row{display:grid;grid-template-columns:30px 220px 108px 92px 92px minmax(0,1fr) auto;
gap:14px;align-items:center;background:var(--panel);border:1px solid var(--line);
border-radius:10px;padding:10px 14px;color:var(--tx)}
.ht-row:hover{border-color:var(--blu);text-decoration:none}
.ht-rank{font:600 16px ui-monospace,Menlo,monospace;color:#6f7b90;text-align:center}
.ht-ip b{display:block;font:600 14px ui-monospace,Menlo,monospace}
.ht-ip span{display:block;color:var(--dim);font-size:12px;margin-top:2px;
overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.ht-radar svg{width:100%;height:auto;display:block}
.ht-metric b{display:block;font-size:16px;line-height:1.2}
.ht-metric span{display:block;color:var(--dim);font-size:11px;margin-top:2px}
.ht-why{font-size:12px;color:var(--dim);overflow:hidden;display:-webkit-box;
-webkit-line-clamp:2;-webkit-box-orient:vertical}
.ht-go{font-size:12px;color:var(--blu);white-space:nowrap}
.home-more{margin-top:22px;border-top:1px solid var(--line);padding-top:12px}
.home-more summary{cursor:pointer;color:var(--dim);font-size:13px}
@media(max-width:1100px){
.ht-row{grid-template-columns:26px 200px 90px 80px minmax(0,1fr) auto}
.ht-row .ht-radar{display:none}}
@media(max-width:860px){
.side{position:static;width:auto;flex-direction:row;overflow-x:auto;padding:8px}
.side .brand{padding:6px 10px}.side .ext{margin:0}.main{margin:0}
.wrap,.tabs{padding-left:16px;padding-right:16px}
.tabs{flex-wrap:wrap;overflow:visible;padding-top:4px}
.ipsearch{flex-basis:100%;width:100%;margin:0;padding:0 0 10px}
.ipsearch input{flex:1;width:auto}
.case{grid-template-columns:1fr;gap:8px}
.ht-row{grid-template-columns:24px minmax(0,1fr) auto}
.ht-row .ht-metric,.ht-row .ht-why{display:none}}
"""

# Long tables scroll in place and long explanations fold away.
JS = """
var filtered=!!document.querySelector('.wrap input,.wrap select');
document.querySelectorAll('.wrap table:not(.matrix):not(.samples)').forEach(function(t){
  if(t.rows.length<2){var e=document.createElement('div');e.className='empty';
    e.textContent='Nothing to show here for this data.';t.parentNode.replaceChild(e,t);return;}
  var d=document.createElement('div');d.className='tablebox';t.parentNode.insertBefore(d,t);d.appendChild(t);
  if(!filtered&&t.rows.length>11){
    var q=document.createElement('input');q.type='search';q.className='tablefind';
    q.placeholder='Search this table';q.setAttribute('aria-label','Search this table');
    d.parentNode.insertBefore(q,d);
    q.addEventListener('input',function(){var v=q.value.toLowerCase();
      Array.prototype.slice.call(t.rows,1).forEach(function(r){
        r.hidden=r.textContent.toLowerCase().indexOf(v)<0});});
  }});
document.querySelectorAll('.wrap p.explain').forEach(function(p){
  var d=document.createElement('details');d.className='how';d.innerHTML='<summary>How this works</summary>';
  p.parentNode.insertBefore(d,p);d.appendChild(p);});
"""

# Command palette: live search from every page, no page reload until you open a hit.
CMDK_JS = r"""
(function(){
  var box=document.getElementById('cmd');
  if(!box || !window.fetch) return;
  var input=document.getElementById('cmd-input');
  var results=document.getElementById('cmd-results');
  var quick=document.getElementById('cmd-quick');
  var status=document.getElementById('cmd-status');
  var timer=null, lastQ='', items=[], sel=-1;
  function setStatus(t){ if(status) status.textContent=t; }
  function open(q){
    box.hidden=false; document.body.classList.add('cmd-open');
    input.value=q||''; input.focus();
    if(input.value.trim()) run(input.value); else showQuick();
  }
  function close(){ box.hidden=true; document.body.classList.remove('cmd-open'); }
  function showQuick(){
    lastQ=''; sel=-1; items=[];
    quick.hidden=false;
    results.textContent='';
    var p=document.createElement('div'); p.className='cmd-empty';
    p.textContent='Start typing to search every case and source.';
    results.appendChild(p);
    setStatus('ready');
  }
  function makeItem(row, q){
    var a=document.createElement('a');
    a.className='cmd-item';
    a.href='/investigate/'+encodeURIComponent(row.src);
    var ip=document.createElement('span'); ip.className='ci-ip'; ip.textContent=row.src;
    var main=document.createElement('span'); main.className='ci-main';
    var v=document.createElement('span'); v.className='ci-verdict';
    v.textContent=row.verdict || row.label || 'unclassified';
    var meta=document.createElement('span'); meta.className='ci-meta';
    var bits=[row.country || 'unknown'];
    if(row.sessions) bits.push(Number(row.sessions).toLocaleString()+' sessions');
    if(row.risk) bits.push('risk '+Number(row.risk).toFixed(1));
    if(row.ml != null) bits.push('ML '+Math.round(row.ml*100)+'%');
    meta.textContent=bits.join(' · ');
    main.appendChild(v); main.appendChild(meta);
    var tag=document.createElement('span'); tag.className='ci-tag';
    tag.textContent=(row.src.toLowerCase()===q.toLowerCase()) ? 'exact' :
      (row.kind==='case' ? 'case' : 'source');
    a.appendChild(ip); a.appendChild(main); a.appendChild(tag);
    a.addEventListener('mouseenter', function(){
      items.forEach(function(x){ x.classList.remove('sel'); });
      a.classList.add('sel'); sel=items.indexOf(a);
    });
    return a;
  }
  function render(rows, q){
    results.textContent=''; quick.hidden=true; sel=-1;
    if(!rows.length){
      var empty=document.createElement('div'); empty.className='cmd-empty';
      empty.textContent='No case or source matches “'+q+'”.';
      var all=document.createElement('a');
      all.href='/investigate?q='+encodeURIComponent(q);
      all.textContent='Search all cases →';
      empty.appendChild(document.createElement('br')); empty.appendChild(all);
      results.appendChild(empty); items=[]; setStatus('no match');
      return;
    }
    rows.forEach(function(row){ results.appendChild(makeItem(row,q)); });
    var all=document.createElement('a');
    all.className='cmd-item cmd-all';
    all.href='/investigate?q='+encodeURIComponent(q);
    var ip=document.createElement('span'); ip.className='ci-ip'; ip.textContent='All cases';
    var main=document.createElement('span'); main.className='ci-main';
    var v=document.createElement('span'); v.className='ci-verdict'; v.textContent='Search “'+q+'” in the case finder';
    main.appendChild(v);
    var tag=document.createElement('span'); tag.className='ci-tag'; tag.textContent='enter';
    all.appendChild(ip); all.appendChild(main); all.appendChild(tag);
    results.appendChild(all);
    items=[].slice.call(results.querySelectorAll('.cmd-item'));
    setStatus(items.length+' results');
  }
  function run(q){
    lastQ=q;
    setStatus('searching…');
    fetch('/api/search?q='+encodeURIComponent(q)+'&limit=10',{credentials:'same-origin'})
      .then(function(r){ if(!r.ok) throw new Error(r.status); return r.json(); })
      .then(function(rows){ if(q===lastQ) render(rows,q); })
      .catch(function(){ if(q===lastQ) setStatus('search unavailable — press Enter'); });
  }
  function select(i){
    if(!items.length) return;
    sel=(i+items.length)%items.length;
    items.forEach(function(x,j){ x.classList.toggle('sel', j===sel); });
    items[sel].focus();
  }
  input.addEventListener('input', function(){
    clearTimeout(timer);
    var q=input.value.trim();
    if(!q){ showQuick(); return; }
    setStatus('searching…');
    timer=setTimeout(function(){ run(q); },120);
  });
  input.addEventListener('keydown', function(e){
    if(e.key==='ArrowDown'){ e.preventDefault(); select(sel<0?0:sel+1); }
    else if(e.key==='ArrowUp'){ e.preventDefault(); select(sel<0?items.length-1:sel-1); }
    else if(e.key==='Enter'){
      e.preventDefault();
      if(items[sel]) items[sel].click();
      else if(input.value.trim()) location.href='/investigate?q='+encodeURIComponent(input.value.trim());
    }
  });
  results.addEventListener('keydown', function(e){
    if(e.key==='ArrowDown'){ e.preventDefault(); select(sel+1); }
    else if(e.key==='ArrowUp'){ e.preventDefault(); select(sel-1); }
    else if(e.key==='Escape'){ e.preventDefault(); close(); input.focus(); }
  });
  box.addEventListener('click', function(e){
    if(e.target.matches('.cmd-scrim')) close();
  });
  quick.addEventListener('click', function(e){
    var b=e.target.closest('[data-q]');
    if(!b) return;
    input.value=b.dataset.q; run(b.dataset.q); input.focus();
  });
  document.querySelectorAll('[data-cmdk]').forEach(function(el){
    el.addEventListener('click', function(e){
      e.preventDefault(); open('');
    });
  });
  // The home hero field hands off to the palette instead of reloading.
  document.querySelectorAll('form.herosearch').forEach(function(f){
    if(f.id==='caseform') return;
    var inp=f.querySelector('input');
    if(inp) inp.addEventListener('focus', function(){ var v=inp.value; inp.blur(); open(v); });
    f.addEventListener('submit', function(e){
      e.preventDefault(); open(inp ? inp.value : '');
    });
  });
  document.addEventListener('keydown', function(e){
    var typing=/^(INPUT|TEXTAREA|SELECT)$/.test((e.target.tagName||'')) ||
      e.target.isContentEditable;
    if((e.metaKey||e.ctrlKey) && e.key.toLowerCase()==='k'){
      e.preventDefault(); open(''); return;
    }
    if(e.key==='/' && !typing && !e.metaKey && !e.ctrlKey && !e.altKey){
      e.preventDefault(); open(''); return;
    }
    if(!box.hidden && e.key==='Escape'){ e.preventDefault(); close(); }
  });
})();
"""


def shell(body, active):
    current = next((tabs for _, tabs in SECTIONS if any(k == active for k, _, _ in tabs)), [])
    side = "".join(
        f"<a href='{tabs[0][2]}' class='{'on' if tabs is current else ''}'>"
        f"<svg viewBox='0 0 24 24' aria-hidden='true'>{ICONS[name]}</svg>{name}</a>"
        for name, tabs in SECTIONS)
    top = "".join(f"<a href='{u}' class='{'on' if k == active else ''}'>{t}</a>"
                  for k, t, u in current)
    search = ("<a class='ipsearch' href='/investigate' data-cmdk "
              "aria-haspopup='dialog' aria-controls='cmd'>"
              "<svg viewBox='0 0 24 24' aria-hidden='true'><circle cx='11' cy='11' r='7'/>"
              "<path d='M16.5 16.5L21 21'/></svg>"
              "<span>Search IP, country, verdict…</span><kbd>Ctrl K</kbd></a>")
    palette = ("<div class='cmd' id='cmd' hidden>"
               "<div class='cmd-scrim'></div>"
               "<div class='cmd-box' role='dialog' aria-modal='true' "
               "aria-label='Search cases and sources'>"
               "<div class='cmd-field'>"
               "<svg viewBox='0 0 24 24' aria-hidden='true'><circle cx='11' cy='11' r='7'/>"
               "<path d='M16.5 16.5L21 21'/></svg>"
               "<input id='cmd-input' type='search' autocomplete='off' spellcheck='false' "
               "placeholder='Search IP, country, verdict…' aria-label='Search cases'>"
               "<kbd>esc</kbd></div>"
               "<div class='cmd-quick' id='cmd-quick'><span>Try</span>"
               "<button type='button' data-q='beacon'>beacon</button>"
               "<button type='button' data-q='RDP'>RDP</button>"
               "<button type='button' data-q='SMB'>SMB</button>"
               "<button type='button' data-q='scanner'>scanner</button>"
               "<button type='button' data-q='console'>console</button></div>"
               "<div class='cmd-results' id='cmd-results' role='listbox'></div>"
               "<div class='cmd-foot'><span><kbd>↑</kbd><kbd>↓</kbd> navigate</span>"
               "<span><kbd>↵</kbd> open</span><span id='cmd-status'>ready</span></div>"
               "</div></div>")
    return (f"<nav class='side' aria-label='Sections'><span class='brand'>Velma</span>{side}"
            "</nav>"
            f"<div class='main'><div class='tabs'>{top}{search}</div>"
            f"<main class='wrap'>{body}</main></div>{palette}"
            f"<style>{velma_refine.CSS}</style>"
            f"<script>{JS}{CMDK_JS}</script>")


# name, rule labels, correlation categories, only visible in THREAT logs
STAGES = [
    ("Recon", {"port_scan", "enumeration"}, {"recon"}, False),
    ("Login attempts", {"credential_attack"}, set(), False),
    ("Exploit", set(), {"webexploit"}, True),
    ("Malware", set(), {"malware"}, True),
    ("Command and control", {"outbound_anomaly"}, {"c2"}, False),
    ("Flood", {"flood"}, {"ddos", "appflood"}, False),
]


def trail(label, categories, threat_loaded):
    out = ["<ol class='trail' aria-label='Attack stages'>"]
    for name, labels, cats, needs_threat in STAGES:
        if label in labels or categories & cats:
            state, word = "hit", "observed"
        elif needs_threat and not threat_loaded:
            state, word = "unknown", "not evaluated"
        else:
            state, word = "", "not observed"
        out.append(f"<li class='{state}' title='{name}: {word}'>{name}</li>")
    return "".join(out) + "</ol>"


def home(R, K=None, B=None, C=None):
    """Start-here triage: the few sources an analyst should open first."""
    cases = [c for c in (B or {}).get("cases", [])
             if not str(c.get("verdict") or "").startswith("background")]
    if cases:
        preds = {p["src"]: p for p in (C or {}).get("predictions", [])}
        bands = {c["src"]: charts.priority_band(c) for c in cases}
        order = {"High": 0, "Medium": 1, "Low": 2}
        cases.sort(key=lambda c: (order.get(bands[c["src"]][0], 3),
                                  -float(c.get("automation_score") or 0),
                                  -float(c.get("risk") or 0),
                                  -int(c.get("sessions") or 0)))
        high = sum(1 for c in cases if bands[c["src"]][0] == "High")
        medium = sum(1 for c in cases if bands[c["src"]][0] == "Medium")
        sessions = sum(int(c.get("sessions") or 0) for c in cases)
        countries = collections.Counter(c.get("country") or "unknown" for c in cases)
        top_country, top_country_n = countries.most_common(1)[0]
        b = ["<h1>Start here</h1>",
             f"<div class='sub'>{esc(R['meta']['start'])} to {esc(R['meta']['end'])} · "
             "the highest-priority sources from this run</div>",
             "<div class='figures'>",
             f"<div><b>{len(cases):,}</b><span>flagged sources</span></div>",
             f"<div><b>{high:,}</b><span>high priority</span></div>",
             f"<div><b>{medium:,}</b><span>medium priority</span></div>",
             f"<div><b>{sessions:,}</b><span>sessions covered</span></div>",
             f"<div><b>{esc(top_country)}</b><span>most common country ({top_country_n})</span></div>",
             "</div>",
             "<form class='herosearch' action='/investigate' method='get' role='search'>"
             "<input type='search' name='q' placeholder='Search any IP, country or verdict' "
             "aria-label='Search cases by IP, country or verdict'>"
             "<button type='submit'>Search</button></form>",
             "<h2>Top sources to review</h2>",
             "<p class='meta'>Ranked by risk, automation and volume. Open a source to see "
             "what it did, why it matters, and what to do next.</p>",
             "<div class='home-triage'>"]
        for i, c in enumerate(cases[:10], 1):
            src = c["src"]
            pred = preds.get(src) or {}
            p_attack = pred.get("p_attack")
            like = f"{float(p_attack):.0%}" if p_attack is not None else "—"
            prio, cls = bands[src]
            why = (c.get("evidence") or [c.get("verdict") or ""])[0]
            verb, _ = charts.recommendation(c)
            f = c.get("features") or {}
            target = f.get("top_port") or f.get("app") or ""
            sub = f"{c.get('country') or 'unknown'} · {c.get('verdict') or 'unclassified'}"
            if target:
                sub += f" · port {target}"
            radar = charts.radar(charts.profile_axes(c), size=120, labels=False,
                                 title=f"Behaviour profile for {src}")
            b.append(
                f"<a class='ht-row' href='/investigate/{esc(src)}'>"
                f"<div class='ht-rank'>{i}</div>"
                f"<div class='ht-ip'><b>{esc(src)}</b><span>{esc(sub)}</span></div>"
                f"<div class='ht-radar'>{radar}</div>"
                f"<div class='ht-metric'><b>{like}</b><span>ML attack likelihood</span></div>"
                f"<div class='ht-metric'><span class='sev {cls}'>{prio}</span>"
                f"<span>risk {float(c.get('risk') or 0):.1f}</span></div>"
                f"<div class='ht-why'>{esc(why)}</div>"
                f"<div class='ht-go'>{esc(verb)} →</div></a>")
        b.append("</div>")
        b.append("<p><a class='btn' href='/investigate'>View all flagged cases</a> "
                 "<a class='btn ghost' href='/sources'>Browse all sources</a> "
                 "<a class='btn ghost' href='/investigate'>Behaviour table</a></p>")
        b.append("<details class='home-more'><summary>More context: signal categories and "
                 "traffic timeline</summary>")
        if K:
            b.append("<h2>Findings by attack category</h2><div class='card'>" + charts.key()
                     + charts.category_bars(K) + "</div>")
        trends = (K or {}).get("trends")
        if trends:
            b.append("<h2>Anomaly timeline</h2>" + velma_trends.timeline_card(trends["timeline"]))
        else:
            b.append("<h2>Sessions over time</h2><div class='card'>"
                     + charts.columns(R["meta"].get("timeline", []), "sessions") + "</div>")
        b.append("</details>")
        return "".join(b) + charts.interactive()

    # Fallback when behaviour data is unavailable.
    dossiers = {d["src"]: d for d in R["dossiers"]}
    found = K["findings"] if K else []
    loaded = bool(K and K["meta"]["threat_loaded"])
    order = [f["src"] for f in charts.priority(K)] if K else []
    order += [d["src"] for d in sorted(R["dossiers"], key=lambda d: -d["risk"])
              if d["label"] != "background"]
    order = list(dict.fromkeys(order))
    figures = [(f"{R['meta']['sessions']:,}", "sessions"),
               (f"{R['meta']['sources']:,}", "sources"),
               (f"{len(order):,}", "sources to review"),
               (f"{K['meta']['alerts']:,}" if loaded else "Not loaded", "threat alerts")]
    b = ["<h1>What needs attention</h1>",
         f"<div class='sub'>{esc(R['meta']['start'])} to {esc(R['meta']['end'])}</div>",
         "<div class='figures'>",
         "".join(f"<div><b>{n}</b><span>{label}</span></div>" for n, label in figures),
         "</div><div class='cases'>"]
    for src in order[:8]:
        d = dossiers.get(src, {})
        mine = [f for f in found if f["src"] == src]
        cats = {f["category"] for f in mine}
        why = (mine[0]["status"] if mine else "rule label: " + d.get("label", "none"))
        if not mine and d.get("label") == "beacon" and d.get("inbound"):
            why = "inbound periodic check-ins, no attack stage"
        b.append(f"<div class='case'><div><a class='ip' href='/investigate/{esc(src)}'>{esc(src)}</a>"
                 f"<small>{esc(d.get('country') or 'unknown country')}, {esc(why)}</small></div>"
                 + trail(d.get("label"), cats, loaded)
                 + f"<a class='btn' href='/investigate/{esc(src)}'>Follow attack</a></div>")
    if not order:
        b.append("<p>Nothing is flagged. Check <a href='/events'>the sessions</a>.</p>")
    b.append("</div>")
    if len(order) > 8:
        b.append(f"<p><a href='/investigate'>See all cases</a> ({len(order):,} to review)</p>")
    if K:
        b.append("<h2>Findings by attack category</h2><div class='card'>" + charts.key()
                 + charts.category_bars(K) + "</div>")
    else:
        b.append("<p class='meta'>Run tools/pan_correlate.py to add correlation findings.</p>")
    trends = (K or {}).get("trends")
    if trends:
        b.append("<h2>Anomaly timeline</h2>" + velma_trends.timeline_card(trends["timeline"]))
    else:
        b.append("<h2>Sessions over time</h2><div class='card'>"
                 + charts.columns(R["meta"].get("timeline", []), "sessions") + "</div>")
    return "".join(b) + charts.interactive()
