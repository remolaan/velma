#!/usr/bin/python3.12
"""Velma web console (stdlib only).

Serves the research output as a multi-page web app:
    /                 overview
    /sources          searchable source table
    /source/<ip>      full dossier
    /campaigns        campaigns + coordinated cadence
    /ml               model metrics
    /reports          generated weekly reports
    /api/*            JSON

Usage:
    velma_web.py --data analysis --port 8080 --host 127.0.0.1
"""
import argparse
import base64
import collections
import csv
import datetime
import functools
import glob
import gzip
import hmac
import html
import http.client
import io
import json
import math
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import velma_cases as cases
import velma_charts as charts
import velma_refine as refine
import velma_story
import velma_trends
import velma_ui as ui

CSS = """
:root{--bg:#11151d;--panel:#191f2a;--line:#2c3444;--tx:#c9d1d9;--dim:#8b949e;
--red:#f85149;--org:#d29922;--grn:#3fb950;--blu:#58a6ff;--pur:#bc8cff}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--tx);
font:14px/1.5 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif}
a{color:var(--blu);text-decoration:none}
a:hover{text-decoration:underline}
header{position:sticky;top:0;z-index:5;background:#11151dee;backdrop-filter:blur(6px);
border-bottom:1px solid var(--line)}
nav{max-width:1240px;margin:0 auto;padding:10px 20px;display:flex;gap:10px;
align-items:center;flex-wrap:wrap}
nav .brand{font-weight:700;color:var(--tx);margin-right:10px}
nav a{color:var(--dim);font-size:13px;white-space:nowrap}
nav a.on{color:var(--tx)}
.wrap{max-width:1240px;margin:0 auto;padding:26px 20px 90px}
h1{font-size:25px;margin:0 0 4px}
h2{font-size:18px;margin:30px 0 12px;border-bottom:1px solid var(--line);padding-bottom:6px}
h3{font-size:15px;margin:16px 0 6px;color:var(--blu)}
.sub{color:var(--dim);margin-bottom:20px;font-size:13px}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.kpi{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:14px}
.kpi .n{font-size:23px;font-weight:600}
.kpi .l{color:var(--dim);font-size:11px;text-transform:uppercase;letter-spacing:.05em}
table{width:100%;border-collapse:collapse;background:var(--panel);
border:1px solid var(--line);border-radius:8px;overflow:hidden}
th,td{padding:7px 10px;text-align:left;border-bottom:1px solid var(--line);
font-size:13px;vertical-align:top}
th{background:#202837;color:var(--dim);font-weight:600;font-size:11px;
text-transform:uppercase;letter-spacing:.04em}
tr:last-child td{border-bottom:none}
tbody tr:hover{background:#1e2532}
code{background:#232b39;padding:1px 5px;border-radius:4px;font-size:12px}
.tag{display:inline-block;padding:1px 7px;border-radius:10px;font-size:11px;
border:1px solid var(--line);color:var(--dim);margin:1px}
.tag.red{color:var(--red);border-color:#6e2a2a}
.tag.org{color:var(--org);border-color:#6b4f1a}
.tag.grn{color:var(--grn);border-color:#2a5a35}
.card{background:var(--panel);border:1px solid var(--line);border-radius:8px;
padding:14px 16px;margin:12px 0}
.meta{color:var(--dim);font-size:12px}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
.risk{font-weight:700}
.r-hi{color:var(--red)}.r-md{color:var(--org)}.r-lo{color:var(--grn)}
.lbl{fill:var(--dim);font-size:11px;font-family:monospace}
.val{fill:var(--tx);font-size:11px;font-family:monospace}
.note{background:#1c2128;border-left:3px solid var(--org);padding:10px 14px;
margin:12px 0;color:var(--dim);font-size:13px}
input,select{background:#11151d;color:var(--tx);border:1px solid var(--line);
border-radius:6px;padding:7px 10px;font-size:13px}
.filters{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));
gap:10px;align-items:end}
.filters label{display:flex;flex-direction:column;gap:4px}
.filters input,.filters select{width:100%}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:16px}
@media(max-width:900px){.grid2{grid-template-columns:1fr}}
.steps{display:flex;flex-wrap:wrap;gap:8px;margin:10px 0}
.step{border:1px solid var(--line);border-radius:6px;padding:6px 10px;
background:#1e2532;font-size:12px}
.step b{color:var(--blu)}
.pill{font-size:11px;color:var(--dim)}
.legend{display:flex;gap:16px;flex-wrap:wrap;font-size:12px;color:var(--dim);margin-top:8px}
.legend span{display:inline-flex;align-items:center;gap:6px}
.dot{width:9px;height:9px;border-radius:50%;display:inline-block}
.chips{display:flex;flex-wrap:wrap;gap:6px}
.chip{display:inline-flex;align-items:center;gap:7px;background:#1e2532;
border:1px solid var(--line);border-left:3px solid var(--blu);border-radius:6px;
padding:2px 8px;font-size:12px;max-width:100%}
.chip b{font-size:11px;min-width:13px;text-align:center}
.chip em{font-style:normal;color:var(--dim);font-size:11px;white-space:nowrap}
.chip a{white-space:nowrap}
.meter{background:#232b39;border-radius:999px;height:7px;overflow:hidden;margin-top:7px}
.meter>i{display:block;height:100%;border-radius:999px}
.grid3{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:14px}
.mcard{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:16px}
.mcard h3{margin:0 0 2px;color:var(--tx);font-size:14px}
.mcard .big{font-size:30px;font-weight:700;line-height:1.15;margin:6px 0 0}
.mcard .hint{color:var(--dim);font-size:12px;margin-top:6px}
.matrix td{text-align:center;font-variant-numeric:tabular-nums;font-size:12px}
.matrix th{text-align:center;font-size:11px}
.matrix td.rowh{text-align:left;background:#1e2532;font-weight:600}
.cm-cell{padding:14px;border-radius:6px;text-align:center;border:1px solid var(--line)}
.cm-cell .n{font-size:24px;font-weight:700}
.cm-cell .l{font-size:11px;color:var(--dim);text-transform:uppercase;letter-spacing:.04em}
.explain{color:var(--dim);font-size:13px;max-width:900px;margin:4px 0 10px}

.btn{display:inline-flex;align-items:center;gap:6px;background:#1f6feb22;
color:var(--blu);border:1px solid #1f6feb66;border-radius:7px;padding:6px 11px;
font-size:13px;cursor:pointer}
.btn:hover{background:#1f6feb33;text-decoration:none}
.btn.ghost{background:transparent;border-color:var(--line);color:var(--dim)}
.btn.ghost:hover{color:var(--tx)}

/* sources + behaviour workbenches */
.pagehead{display:flex;justify-content:space-between;gap:18px;align-items:flex-end;flex-wrap:wrap}
.pagehead .sub{margin:2px 0 0}
.statusline{display:flex;gap:18px;flex-wrap:wrap;color:var(--dim);font-size:12px;margin:10px 0 0}
.statusline b{color:var(--tx)}
.howgrid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:18px;margin:10px 0 4px}
.howgrid h3{margin:0 0 6px}
.howlist{margin:0;padding-left:18px;color:var(--dim);font-size:12px}
.howlist li{margin:4px 0}
.howlist b{color:var(--tx)}
.toolbar{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin:14px 0 10px}
.toolbar input[type=search]{min-width:250px}
.rangebox{display:flex;align-items:center;gap:9px;background:#11151d;border:1px solid var(--line);border-radius:6px;padding:5px 10px}
.rangebox input[type=range]{width:110px;padding:0}
.rangebox b{color:var(--tx);min-width:20px;text-align:right;font-variant-numeric:tabular-nums}
.switch{display:inline-flex;align-items:center;gap:7px;color:var(--dim);font-size:12px;white-space:nowrap;cursor:pointer}
.classchip{display:inline-flex;align-items:center;gap:7px;background:#1e2532;border:1px solid var(--line);color:var(--dim);border-radius:999px;padding:3px 10px;font-size:12px;cursor:pointer;font-family:inherit}
.classchip b{color:var(--tx);font-variant-numeric:tabular-nums}
.classchip.on{border-color:var(--blu);color:var(--tx);background:#1f2b44}
.classchip:hover{color:var(--tx)}
.badge{display:inline-block;min-width:48px;text-align:center;padding:2px 8px;border-radius:999px;font-size:12px;font-weight:600;font-variant-numeric:tabular-nums;border:1px solid var(--line)}
.badge.hi{color:var(--red);border-color:#6e2a2a;background:#f8514911}
.badge.md{color:var(--org);border-color:#6b4f1a;background:#d2992211}
.badge.lo{color:var(--grn);border-color:#2a5a35;background:#3fb95011}
.badge.conf-high{color:var(--grn);border-color:#2a5a35}
.badge.conf-medium{color:var(--org);border-color:#6b4f1a}
.badge.conf-low{color:var(--dim)}
.num{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
.rowacts a{margin-right:10px;font-size:12px;white-space:nowrap}
.rowacts a:last-child{margin-right:0}
.pager{display:flex;align-items:center;gap:10px;margin:12px 0;color:var(--dim);font-size:12px}
.pager button{padding:5px 12px;font-size:12px}
.pager button:disabled{opacity:.4;cursor:default}
.pager .pg{margin-left:auto}
.legendline{display:flex;gap:16px;flex-wrap:wrap;color:var(--dim);font-size:12px;margin:8px 0}
.legendline .dot{width:8px;height:8px}
.dot.hi{background:var(--red)}.dot.md{background:var(--org)}.dot.lo{background:var(--grn)}
.autocell{display:flex;align-items:center;gap:8px;min-width:110px}
.autocell .meter{flex:1;margin:0}
.emptyrow{padding:18px;color:var(--dim);text-align:center}
.hunt-head{display:flex;justify-content:space-between;align-items:flex-end;
gap:20px;flex-wrap:wrap;margin-bottom:14px}
.hunt-kicker{font-size:10px;letter-spacing:.28em;color:var(--blu);font-weight:700;
margin-bottom:6px}
.hunt-head h1{margin:0 0 8px;font-size:30px;letter-spacing:-.02em}
.hunt-badges{display:flex;gap:6px;flex-wrap:wrap}
.hbadge{font-size:11px;border:1px solid var(--line);border-radius:999px;
padding:2px 9px;color:var(--dim);background:#191f2a}
.hbadge.hi{color:#ffa198;border-color:#6e2a2a;background:#f8514911}
.hunt-actions{display:flex;gap:8px;flex-wrap:wrap}
.hunt-story{font-size:12px;color:var(--dim);background:#12161c;border:1px solid var(--line);
border-radius:8px;padding:9px 12px;margin-bottom:14px;line-height:1.8}
.hunt-story b{color:var(--tx);font-weight:600}
.hunt-story .muted{color:#6e7681;font-family:monospace;font-size:11px}
.hunt-story .arr{color:var(--blu);margin:0 4px}
.hunt-shell{display:grid;grid-template-columns:minmax(0,1fr) 360px;gap:16px;
align-items:start}
.hunt-main{min-width:0}
.hunt-stage{position:relative;height:640px;border:1px solid var(--line);
border-radius:14px;overflow:hidden;
background:radial-gradient(900px 500px at 50% 0%,#12233b 0%,#11151d 60%,#0a0d12 100%)}
.hunt-stage svg{width:100%;height:100%;display:block;cursor:grab;touch-action:none}
.hunt-stage svg:active{cursor:grabbing}
.hunt-tools{position:absolute;top:12px;left:12px;display:flex;gap:5px;z-index:3}
.hunt-tools button{background:#191f2ae6;border:1px solid var(--line);color:var(--tx);
width:32px;height:30px;border-radius:6px;font-size:14px;cursor:pointer}
.hunt-tools button:hover{border-color:var(--blu);color:var(--blu)}
.hunt-hud{position:absolute;top:12px;right:12px;z-index:3;display:flex;
flex-direction:column;align-items:flex-end;gap:3px;pointer-events:none}
#hunt-clock{font-family:ui-monospace,monospace;font-size:15px;color:#e6edf3;
background:#11151dcc;border:1px solid var(--line);border-radius:6px;padding:3px 9px}
#hunt-state{font-size:10px;color:#6e7681;text-transform:uppercase;letter-spacing:.08em;max-width:270px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.hunt-legend{position:absolute;left:12px;bottom:10px;display:flex;gap:12px;
flex-wrap:wrap;font-size:10px;color:#8b949e;background:#11151db8;padding:5px 9px;
border-radius:6px;border:1px solid #232b39;max-width:calc(100% - 24px)}
.hunt-legend span{display:inline-flex;align-items:center;gap:5px}
.hunt-legend i{width:8px;height:8px;border-radius:50%;display:inline-block}
.hunt-scrub{display:flex;align-items:center;gap:12px;margin-top:10px}
.hunt-scrub button{background:#191f2a;border:1px solid var(--line);color:var(--tx);
border-radius:7px;padding:7px 12px;cursor:pointer;font-size:12px;white-space:nowrap}
.hunt-scrub button:hover{border-color:var(--blu);color:var(--blu)}
.hunt-scrub input{flex:1;accent-color:#58a6ff}
#scrub-label{font-size:11px;color:var(--dim);min-width:76px;text-align:right}

.hunt-legend.out{position:static;background:transparent;border:0;padding:0;
margin-top:9px;font-size:10px}
.hunt-mini{position:absolute;right:8px;top:58px;bottom:26px;width:18px;z-index:3}
.hunt-mini::before{content:'';position:absolute;left:8px;top:0;bottom:0;width:2px;
background:#232b39;border-radius:2px}
#minifill{position:absolute;left:8px;top:0;width:2px;height:100%;border-radius:2px;
background:linear-gradient(#58a6ff,#bc8cff);opacity:.75}
.mini-dot{position:absolute;left:3px;width:12px;height:12px;border-radius:50%;
border:1px solid #11151d;padding:0;cursor:pointer;transform:translateY(-50%)}
.mini-dot:hover{box-shadow:0 0 0 3px #58a6ff55}
.node.kind-scan .halo{animation:pulse 2.4s ease-in-out infinite}
.node.kind-auth .halo{animation:pulse 2.9s ease-in-out infinite}
@keyframes pulse{0%,100%{opacity:.12}50%{opacity:.42}}
.node .ring{transition:stroke-width .2s, filter .2s}
.node .halo{opacity:.12;transition:opacity .2s}
.node:hover .halo{opacity:.36}
.node.sel .halo{opacity:.5}
.node.sel .ring{stroke-width:4}
.node.future{opacity:.16}
.node{cursor:pointer;transition:opacity .25s}
.node .ntitle{fill:#e6edf3;font:600 13px/1.2 -apple-system,Segoe UI,Roboto,sans-serif}
.node .ntitle.big{font-size:15px;font-family:ui-monospace,monospace}
.node .nsub{fill:#8b949e;font:11px -apple-system,Segoe UI,Roboto,sans-serif}
.node .ntime{fill:#6e7681;font:10px ui-monospace,monospace;letter-spacing:.5px}
.node .nmeta{fill:#58a6ff;font:9px ui-monospace,monospace;opacity:.8}
.node .icon{color:inherit}
.edge{transition:opacity .25s}
.edge.future{opacity:.10}
.elabel{fill:#6e7681;font:9px ui-monospace,monospace;paint-order:stroke;
stroke:#11151d;stroke-width:3}
.raildot{cursor:pointer;transition:r .2s,opacity .2s}
.raildot:hover{r:6;opacity:1}
.drawer{background:var(--panel);border:1px solid var(--line);border-radius:14px;
padding:16px;position:sticky;top:78px;max-height:calc(100vh - 100px);overflow:auto}
.drawer-kicker{font-size:9px;letter-spacing:.2em;color:var(--blu);
text-transform:uppercase;margin-bottom:4px}
.drawer h2{margin:0 0 2px;font-size:18px;border:0;padding:0}
.drawer-sub{color:var(--dim);font-size:12px;margin-bottom:4px}
.drawer-time{font-family:ui-monospace,monospace;font-size:12px;color:#e6edf3;
background:#11151d;border:1px solid var(--line);border-radius:6px;
padding:3px 8px;display:inline-block;margin:8px 0}
.metrics{display:grid;grid-template-columns:1fr 1fr;gap:7px;margin:10px 0}
.metric{background:#11151d;border:1px solid #232b39;border-radius:7px;padding:7px 9px;
min-width:0}
.metric span{display:block;font-size:9px;color:#6e7681;text-transform:uppercase;
letter-spacing:.06em}
.metric b{display:block;font-size:13px;color:var(--tx);font-weight:600;
overflow-wrap:anywhere}
.drawer-sec{font-size:9px;letter-spacing:.18em;color:#6e7681;text-transform:uppercase;
margin:14px 0 6px}
.drawer .facts{margin:0;padding-left:16px;font-size:12px;color:var(--dim)}
.drawer .facts li{margin-bottom:5px}
.samples{font-size:10px}
.samples th,.samples td{padding:4px 5px}
.drawer-links{margin-top:14px;font-size:12px}
.hunt-stats{display:flex;gap:10px;flex-wrap:wrap;margin:10px 0 18px}
.hunt-stat{background:var(--panel);border:1px solid var(--line);border-left:3px solid;
border-radius:8px;padding:8px 14px;min-width:120px}
.hunt-stat b{font-size:21px;display:block;line-height:1.1}
.hunt-stat span{font-size:10px;color:var(--dim);text-transform:uppercase;
letter-spacing:.06em}
.hunt-filters{display:flex;gap:12px;align-items:center;flex-wrap:wrap;margin-bottom:14px}
.hunt-filters input{min-width:260px;flex:1;max-width:420px}
.hunt-cats{display:flex;gap:5px;flex-wrap:wrap}
.hunt-cats button{background:#191f2a;border:1px solid var(--line);color:var(--dim);
border-radius:999px;padding:4px 10px;font-size:11px;cursor:pointer}
.hunt-cats button span{color:#6e7681;font-size:10px}
.hunt-cats button.on{color:var(--tx);border-color:var(--blu);background:#1f6feb22}
.hunt-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(280px,1fr));
gap:12px}
.casecard{display:block;background:linear-gradient(160deg,#191f2a,#11161d);
border:1px solid var(--line);border-left:3px solid var(--accent,#58a6ff);
border-radius:12px;padding:13px 14px;color:var(--tx);transition:transform .15s,
border-color .15s,box-shadow .15s;min-width:0}
.casecard:hover{transform:translateY(-2px);border-color:var(--accent,#58a6ff);
box-shadow:0 10px 24px #0008;text-decoration:none}
.cc-top{display:flex;justify-content:space-between;align-items:center;gap:8px}
.cc-ip{font-size:14px;font-weight:700;letter-spacing:.01em}
.cc-dot{width:8px;height:8px;border-radius:50%;background:var(--accent,#58a6ff);
box-shadow:0 0 10px var(--accent,#58a6ff)}
.cc-verdict{font-size:12px;color:var(--dim);margin:6px 0 2px;height:34px;
overflow:hidden;line-height:1.35}
.cc-path{width:100%;height:36px;display:block;margin:2px 0 4px}
.cc-meta{display:flex;justify-content:space-between;gap:8px;font-size:10px;
color:#6e7681;font-family:ui-monospace,monospace;white-space:nowrap;
overflow:hidden}
.cc-foot{display:flex;justify-content:space-between;gap:8px;font-size:10px;
color:#8b949e;margin-top:7px;border-top:1px solid #232b39;padding-top:6px}
/* in-page nav for the consolidated case view */
.casenav{display:flex;gap:6px;flex-wrap:wrap;align-items:center;position:sticky;top:0;
z-index:4;background:#11151df2;border:1px solid var(--line);border-radius:10px;
padding:7px 9px;margin:12px 0 4px;backdrop-filter:blur(6px)}
.casenav a{font-size:12px;color:var(--dim);padding:4px 10px;border-radius:6px}
.casenav a:hover{background:#232d42;color:var(--tx);text-decoration:none}
.casenav a:first-child{color:var(--tx)}
.facts-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(200px,1fr));gap:14px}
.facts-grid b{display:block;font-weight:600;overflow-wrap:anywhere}
.facts-grid span{display:block;color:var(--dim);font-size:12px}
.case section{scroll-margin-top:64px}
section[id],div[id='summary']{scroll-margin-top:76px}
.casenext{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin:28px 0 0;
border-top:1px solid var(--line);padding-top:16px}
.casenext a{display:flex;flex-direction:column;gap:3px;background:var(--panel);
border:1px solid var(--line);border-radius:10px;padding:12px 14px;color:var(--tx)}
.casenext a:hover{border-color:var(--blu);text-decoration:none}
.casenext a.next{text-align:right;align-items:flex-end}
.casenext span{font-size:10px;letter-spacing:.12em;text-transform:uppercase;color:#6e7681}
.casenext b{font-size:14px}
.casenext small{color:var(--dim);font-size:12px;overflow:hidden;text-overflow:ellipsis;
white-space:nowrap;max-width:100%}
@media(max-width:700px){.casenext{grid-template-columns:1fr}}

/* per-source SOC triage + radar */
.triage{background:linear-gradient(160deg,#171e2a,#11161d);border:1px solid var(--line);
border-radius:14px;padding:16px 18px;margin:14px 0 18px}
.triage-head{display:flex;justify-content:space-between;gap:16px;align-items:flex-start;
flex-wrap:wrap;margin-bottom:10px}
.triage-kicker{font-size:9px;letter-spacing:.24em;color:var(--blu);font-weight:700;
margin-bottom:4px}
.triage-head h2{margin:0 0 4px;font-size:20px;border:0;padding:0}
.triage-tags{display:flex;gap:6px;flex-wrap:wrap;align-items:center}
.sev{font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.05em;
border-radius:999px;padding:3px 10px;border:1px solid var(--line)}
.sev.hi{color:#ffa198;border-color:#6e2a2a;background:#f8514911}
.sev.md{color:#e3b341;border-color:#6b4f1a;background:#d2992211}
.sev.lo{color:#7ee787;border-color:#2a5a35;background:#3fb95011}
.triage-body{display:grid;grid-template-columns:290px minmax(0,1fr);gap:18px;
align-items:center}
.radar-wrap{min-width:0}
.radar{width:100%;height:auto;display:block;max-width:290px;margin:0 auto}
.radar-label{fill:#8b949e;font:10px ui-monospace,Menlo,monospace}
.radar-value{fill:#e6edf3;font:600 10px ui-monospace,Menlo,monospace}
.radar-cap{text-align:center;color:#6e7681;font-size:10px;text-transform:uppercase;
letter-spacing:.08em;margin-top:2px}
.triage-copy{min-width:0}
.triage-metrics{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:8px}
.triage-metrics>div{background:#11151d;border:1px solid #232b39;border-radius:8px;
padding:7px 9px;min-width:0}
.triage-metrics b{display:block;font-size:16px;line-height:1.2;overflow-wrap:anywhere}
.triage-metrics span{display:block;color:#6e7681;font-size:9px;text-transform:uppercase;
letter-spacing:.05em}
.triage-signals{margin:12px 0 8px;padding-left:18px;color:var(--dim);font-size:12px}
.triage-signals li{margin-bottom:4px}
.triage-rec{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin-top:10px;
border-top:1px solid var(--line);padding-top:10px}
.triage-label{display:block;font-size:9px;letter-spacing:.16em;color:#6e7681;
text-transform:uppercase;margin-bottom:2px}
.triage-rec b{font-size:13px;color:var(--tx)}
.triage-rec p{margin:3px 0 0;font-size:12px;color:var(--dim)}
@media(max-width:1040px){
 .hunt-shell{grid-template-columns:1fr}
 .drawer{position:static;max-height:none;order:2}
 .hunt-stage{height:560px}
 .triage-body{grid-template-columns:1fr}
 .radar{max-width:250px}
}
@media(max-width:700px){
 .triage-metrics{grid-template-columns:1fr 1fr}
 .triage-rec{grid-template-columns:1fr}
}
"""


def esc(v):
    return html.escape(str(v))


SERVICE = {
    "21": "ftp", "22": "ssh", "23": "telnet", "25": "smtp", "53": "dns",
    "80": "http", "110": "pop3", "123": "ntp", "135": "msrpc", "139": "netbios",
    "143": "imap", "161": "snmp", "389": "ldap", "443": "https", "445": "smb",
    "993": "imaps", "995": "pop3s", "1433": "mssql", "1521": "oracle",
    "1723": "pptp", "2049": "nfs", "2375": "docker", "3306": "mysql",
    "3389": "rdp", "4444": "metasploit", "5060": "sip", "5432": "postgres",
    "5900": "vnc", "5901": "vnc-1", "6379": "redis", "8080": "http-alt",
    "8088": "http-alt2", "8443": "https-alt", "9200": "elasticsearch",
    "11211": "memcached", "27017": "mongodb", "27999": "unknown",
    "64297": "tpot-ui",
}


def risk_cls(r):
    return "r-hi" if r >= 30 else "r-md" if r >= 18 else "r-lo"


def compact_num(v):
    v = float(v)
    sign = "-" if v < 0 else ""
    a = abs(v)
    for unit, div in (("B", 1e9), ("M", 1e6), ("k", 1e3)):
        if a >= div:
            s = f"{a/div:.1f}".rstrip("0").rstrip(".")
            return f"{sign}{s}{unit}"
    if a >= 10:
        return f"{sign}{a:.0f}"
    return f"{sign}{a:.2f}".rstrip("0").rstrip(".")


def fmt_val(v):
    if isinstance(v, float) and not v.is_integer():
        return f"{v:.1f}"
    return f"{int(v):,}"


def sparkline(series, w=1100, h=118, color="#58a6ff", xlabels=None, ylabel=""):
    series = list(series)
    if not series:
        return "<p class='meta'>no data</p>"
    ml, mr, mt, mb = 58, 16, 12, 28
    pw, ph = w - ml - mr, h - mt - mb
    xs = [i for i, _ in series]
    ys = [c for _, c in series]
    xmin, xmax = min(xs), max(xs)
    mx = max(ys) or 1
    X = lambda i: ml + (pw * (i - xmin) / (xmax - xmin) if xmax > xmin else pw / 2)
    Y = lambda v: mt + ph - ph * (v / mx)
    out = [f'<svg role="img" width="100%" viewBox="0 0 {w} {h}" '
           f'style="max-width:{w}px;height:auto">']
    for f in (0, .5, 1):
        y = Y(mx * f)
        out.append(f'<line x1="{ml}" y1="{y:.1f}" x2="{w-mr}" y2="{y:.1f}" '
                   f'stroke="#2c3444" stroke-dasharray="3 4"/>')
        out.append(f'<text x="{ml-7}" y="{y+4:.1f}" class="lbl" '
                   f'text-anchor="end">{compact_num(mx*f)}</text>')
    pts = " ".join(f"{X(i):.1f},{Y(c):.1f}" for i, c in series)
    out.append(f'<polygon points="{ml},{Y(0):.1f} {pts} {X(xmax):.1f},{Y(0):.1f}" '
               f'fill="{color}" opacity="0.12"/>')
    out.append(f'<polyline fill="none" stroke="{color}" stroke-width="1.8" points="{pts}"/>')
    out.append(f'<line x1="{ml}" y1="{mt+ph}" x2="{w-mr}" y2="{mt+ph}" stroke="#484f58"/>')
    out.append(f'<line x1="{ml}" y1="{mt}" x2="{ml}" y2="{mt+ph}" stroke="#484f58"/>')
    if xlabels:
        n = len(xlabels)
        for k, lab in enumerate(xlabels):
            x = ml + pw * (k / (n - 1) if n > 1 else .5)
            anchor = "start" if k == 0 else ("end" if k == n - 1 else "middle")
            out.append(f'<text x="{x:.1f}" y="{h-8}" class="lbl" '
                       f'text-anchor="{anchor}">{esc(lab)}</text>')
    if ylabel:
        cy = mt + ph / 2
        out.append(f'<text x="14" y="{cy:.1f}" class="lbl" text-anchor="middle" '
                   f'transform="rotate(-90 14 {cy:.1f})">{esc(ylabel)}</text>')
    out.append("</svg>")
    return "".join(out)


def bars(items, color="#58a6ff", width=900, unit=""):
    items = list(items)
    if not items:
        return "<p class='meta'>no data</p>"
    mx = max(abs(v) for _, v in items) or 1
    lw, vw = 250, 90
    pw = width - lw - vw
    row, top, axis = 26, 8, 30
    h = top + len(items) * row + axis
    out = [f'<svg role="img" width="100%" viewBox="0 0 {width} {h}" '
           f'style="max-width:{width}px;height:auto">']
    for f in (0, .25, .5, .75, 1):
        x = lw + pw * f
        out.append(f'<line x1="{x:.1f}" y1="{top}" x2="{x:.1f}" '
                   f'y2="{top+len(items)*row}" stroke="#2c3444" '
                   f'stroke-dasharray="3 4"/>')
        out.append(f'<text x="{x:.1f}" y="{h-10}" class="lbl" '
                   f'text-anchor="middle">{compact_num(mx*f)}</text>')
    for i, (label, v) in enumerate(items):
        y = top + i * row
        bw = max(2, pw * abs(v) / mx)
        short = label if len(label) <= 27 else label[:26] + "…"
        out.append(f'<text x="0" y="{y+17}" class="lbl">{esc(short)}'
                   f'<title>{esc(label)}</title></text>')
        out.append(f'<rect x="{lw}" y="{y+5}" width="{bw:.1f}" height="16" rx="3" '
                   f'fill="{color}"/>')
        out.append(f'<text x="{lw+bw+6:.1f}" y="{y+18}" class="val">'
                   f'{fmt_val(v)}</text>')
    out.append(f'<line x1="{lw}" y1="{top+len(items)*row}" x2="{width-vw}" '
               f'y2="{top+len(items)*row}" stroke="#484f58"/>')
    if unit:
        out.append(f'<text x="{width-4}" y="{h-10}" class="lbl" '
                   f'text-anchor="end">{esc(unit)}</text>')
    out.append("</svg>")
    return "".join(out)


def diverging_bars(items, width=900):
    items = list(items)
    if not items:
        return "<p class='meta'>no data</p>"
    mx = max(abs(v) for _, v in items) or 1
    lw, vw = 190, 70
    pw = width - lw - vw
    mid = lw + pw / 2
    row, top, axis = 26, 8, 34
    h = top + len(items) * row + axis
    out = [f'<svg role="img" width="100%" viewBox="0 0 {width} {h}" '
           f'style="max-width:{width}px;height:auto">']
    for f in (-1, -.5, 0, .5, 1):
        x = mid + (pw / 2) * f
        out.append(f'<line x1="{x:.1f}" y1="{top}" x2="{x:.1f}" '
                   f'y2="{top+len(items)*row}" stroke="#2c3444" '
                   f'stroke-dasharray="3 4"/>')
        out.append(f'<text x="{x:.1f}" y="{h-12}" class="lbl" '
                   f'text-anchor="middle">{compact_num(mx*f)}</text>')
    for i, (label, v) in enumerate(items):
        y = top + i * row
        bw = max(2, (pw / 2) * abs(v) / mx)
        short = label if len(label) <= 22 else label[:21] + "…"
        out.append(f'<text x="0" y="{y+17}" class="lbl">{esc(short)}'
                   f'<title>{esc(label)}</title></text>')
        if v >= 0:
            out.append(f'<rect x="{mid:.1f}" y="{y+5}" width="{bw:.1f}" height="16" '
                       f'rx="3" fill="#f85149"/>')
            out.append(f'<text x="{mid+bw+6:.1f}" y="{y+18}" class="val">{v:+.2f}</text>')
        else:
            out.append(f'<rect x="{mid-bw:.1f}" y="{y+5}" width="{bw:.1f}" height="16" '
                       f'rx="3" fill="#3fb950"/>')
            out.append(f'<text x="{mid-bw-6:.1f}" y="{y+18}" class="val" '
                       f'text-anchor="end">{v:+.2f}</text>')
    out.append(f'<line x1="{mid:.1f}" y1="{top}" x2="{mid:.1f}" '
               f'y2="{top+len(items)*row}" stroke="#8b949e"/>')
    out.append(f'<text x="{lw}" y="{h-12}" class="lbl">← lowers attack score</text>')
    out.append(f'<text x="{width-4}" y="{h-12}" class="lbl" text-anchor="end">'
               f'raises attack score →</text>')
    out.append("</svg>")
    return "".join(out)


CHIP_COLORS = ["#58a6ff", "#3fb950", "#d29922", "#bc8cff", "#f85149", "#39c5cf"]


def ip_chips(examples, dmap):
    out = ["<div class='chips'>"]
    for i, s in enumerate(examples):
        d = dmap.get(s, {})
        col = CHIP_COLORS[i % len(CHIP_COLORS)]
        sess = d.get("sessions")
        meta = (f"{d.get('country') or '?'} · {sess:,} sess"
                if sess is not None else "")
        out.append(f"<span class='chip' style='border-left-color:{col}'>"
                   f"<b style='color:{col}'>{i+1}</b>"
                   f"<a class='mono' href='/investigate/{esc(s)}'>{esc(s)}</a>"
                   f"<em>{esc(meta)}</em></span>")
    out.append("</div>")
    return "".join(out)


def fmt_bytes(n):
    n = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1000 or unit == "TB":
            return f"{n:,.1f} {unit}" if unit != "B" else f"{int(n):,} B"
        n /= 1000


def port_key(p):
    try:
        return (0, int(p))
    except (TypeError, ValueError):
        return (1, str(p))


def pct(a, b):
    return f"{(100.0 * a / b):.1f}%" if b else "0%"


def layout(title, body, active=""):
    return (f"<!doctype html><html><head><meta charset='utf-8'>"
            f"<meta name='viewport' content='width=device-width,initial-scale=1'>"
            "<link rel='icon' href=\"data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Ccircle cx='16' cy='16' r='13' fill='%2311151d' stroke='%2358a6ff' stroke-width='3'/%3E%3Cpath d='M16 7v18M7 16h18' stroke='%2358a6ff' stroke-width='2'/%3E%3C/svg%3E\">"
            f"<title>{esc(title)} · Velma</title><style>{CSS}{charts.CHART_CSS}{ui.CSS}</style></head><body>"
            f"{ui.shell(body, active)}</body></html>")


class Data:
    def __init__(self, datadir):
        self.dir = datadir
        self.research = None
        self.metrics = None
        self.mtime = 0
        self.events = None
        self.events_mtime = 0
        self._stats = None
        self._stats_mtime = 0
        self.behavior = None
        self.behavior_mtime = 0
        self.classification = None
        self.classification_mtime = 0

    def load_events(self):
        path = os.path.join(self.dir, "events.json")
        m = os.path.getmtime(path)
        if self.events is None or m > self.events_mtime:
            self.events = json.load(open(path))
            self.events_mtime = m
        return self.events

    def load(self):
        path = os.path.join(self.dir, "research.json")
        try:
            m = os.path.getmtime(path)
        except OSError:
            m = 0
        if self.research is None or m > self.mtime:
            self.research = json.load(open(path))
            self.mtime = m
            mp = os.path.join(self.dir, "ml_metrics.json")
            self.metrics = json.load(open(mp)) if os.path.exists(mp) else {}
        return self.research, self.metrics

    def load_behavior(self):
        path = os.path.join(self.dir, "behavior.json")
        if not os.path.exists(path):
            return None
        m = os.path.getmtime(path)
        if self.behavior is None or m != self.behavior_mtime:
            self.behavior = json.load(open(path))
            self.behavior_mtime = m
        return self.behavior

    def load_classification(self):
        path = os.path.join(self.dir, "classification.json")
        if not os.path.exists(path):
            return None
        m = os.path.getmtime(path)
        if self.classification is None or m != self.classification_mtime:
            self.classification = json.load(open(path))
            self.classification_mtime = m
        return self.classification

    def stats(self):
        ev = self.load_events()
        if self._stats is not None and self._stats_mtime == self.events_mtime:
            return self._stats
        minutes = {}
        ports = collections.Counter()
        port_bytes = collections.Counter()
        port_src = collections.defaultdict(set)
        apps = collections.Counter()
        app_bytes = collections.Counter()
        protos = collections.Counter()
        actions = collections.Counter()
        ends = collections.Counter()
        rules = collections.Counter()
        dsts = collections.Counter()
        dst_bytes = collections.Counter()
        total_bytes = 0
        for src, rows in ev.items():
            for e in rows:
                ts, dst, dport, sport, proto, app, action, nbytes, elapsed, end, rule = e
                total_bytes += nbytes
                minute = datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M")
                m = minutes.get(minute)
                if m is None:
                    minutes[minute] = [1, nbytes, {src}]
                else:
                    m[0] += 1
                    m[1] += nbytes
                    m[2].add(src)
                ports[dport] += 1
                port_bytes[dport] += nbytes
                port_src[dport].add(src)
                apps[app] += 1
                app_bytes[app] += nbytes
                protos[proto] += 1
                actions[action] += 1
                ends[end] += 1
                rules[rule] += 1
                dsts[dst] += 1
                dst_bytes[dst] += nbytes
        mins = [(k, v[0], v[1], len(v[2])) for k, v in sorted(minutes.items())]
        self._stats = {
            "total_bytes": total_bytes,
            "minutes": mins,
            "ports": sorted(((p, n, port_bytes[p], len(port_src[p])) for p, n in ports.items()),
                            key=lambda x: -x[1]),
            "apps": apps, "app_bytes": app_bytes,
            "protos": protos, "actions": actions, "ends": ends, "rules": rules,
            "dsts": sorted(((d, n, dst_bytes[d]) for d, n in dsts.items()),
                           key=lambda x: -x[1]),
            "dsts_bytes": sorted(((d, n, dst_bytes[d]) for d, n in dsts.items()),
                                 key=lambda x: -x[2]),
        }
        self._stats_mtime = self.events_mtime
        return self._stats


def page_overview(R, M, S=None, C=None):
    meta = R["meta"]
    D = R["dossiers"]
    flagged = [d for d in D if d["label"] != "background"]
    attacks = collections.Counter(d["label"] for d in D)
    countries = collections.Counter(d["country"] or "unknown" for d in D)
    b = []
    b.append("<h1>Security Operations Overview</h1>")
    b.append(f"<div class='sub'>{esc(meta['source'])} · {esc(meta['start'])} → "
             f"{esc(meta['end'])} · {len(D):,} sources</div>")
    b.append("<div class='kpis'>")
    kpis = [(f"{meta['sessions']:,}", "sessions"),
            (f"{len(D):,}", "unique sources"),
            (f"{len(flagged):,}", "flagged sources"),
            (f"{attacks['port_scan']}", "scanners"),
            (f"{attacks['credential_attack']}", "credential attacks"),
            (f"{sum(d['bytes'] for d in D)/1e6:,.0f} MB", "bytes")]
    if C:
        ml_attacks = sum(1 for x in C["predictions"] if x["p_attack"] >= 0.5)
        kpis += [(f"{ml_attacks:,}", "ML predicted attack")]
    if S:
        kpis += [(f"{len(S['ports']):,}", "dst ports"),
                 (f"{len(S['dsts']):,}", "destinations"),
                 (f"{len(S['apps']):,}", "App-IDs"),
                 (f"{len(countries):,}", "countries"),
                 (f"{len(R['campaigns'])}", "campaigns")]
    for n, l in kpis:
        b.append(f"<div class='kpi'><div class='n'>{n}</div><div class='l'>{l}</div></div>")
    b.append("</div>")
    b.append("<p class='meta'>"
             "<a href='/overview'>Traffic breakdown →</a> · "
             "<a href='/overview'>Timeline →</a> · "
             "<a href='/matrix'>Attack matrix →</a> · "
             "<a href='/events'>Session explorer →</a></p>")

    tl = [[i, c] for i, (_, c) in enumerate(meta.get("timeline", []))]
    tlm = [x[0] for x in meta.get("timeline", [])]
    xl = (tlm[0][5:], tlm[len(tlm)//2][5:], tlm[-1][5:]) if len(tlm) >= 3 else None
    b.append("<h2>Traffic timeline</h2>")
    b.append("<div class='card'>" + sparkline(tl, xlabels=xl, ylabel="sessions / min", h=130) +
             f"<div class='meta'>{len(meta.get('timeline', []))} minute buckets, "
             f"peak {max((c for _, c in meta.get('timeline', [])), default=0)} sessions/min</div></div>")

    b.append("<div class='grid2'>")
    b.append("<div><h2>Behaviour classes</h2><div class='card'>" +
             bars(sorted(((k, v) for k, v in attacks.items()), key=lambda x: -x[1]), width=560, unit="sources") +
             "</div></div>")
    b.append("<div><h2>Risk bands</h2><div class='card'>" +
             bars([("critical ≥40", sum(1 for d in D if d["risk"] >= 40)),
                   ("high 30-39", sum(1 for d in D if 30 <= d["risk"] < 40)),
                   ("medium 18-29", sum(1 for d in D if 18 <= d["risk"] < 30)),
                   ("low <18", sum(1 for d in D if d["risk"] < 18))],
                  "#d29922", 560, unit="sources") + "</div></div>")
    b.append("</div>")

    if S:
        b.append("<div class='grid2'>")
        b.append("<div><h2>Top destination ports</h2><div class='card'>" +
                 bars([(f"{p} {SERVICE.get(p, '')}".strip(), n)
                       for p, n, _, _ in S["ports"][:12]], width=560, unit="sessions") + "</div></div>")
        b.append("<div><h2>Top applications</h2><div class='card'>" +
                 bars([(a or "(none)", n) for a, n in S["apps"].most_common(12)],
                      "#bc8cff", 560, unit="sessions") + "</div></div>")
        b.append("</div>")
        b.append("<div class='grid2'>")
        b.append("<div><h2>Top countries</h2><div class='card'>" +
                 bars(countries.most_common(12), "#3fb950", 560, unit="sources") + "</div></div>")
        b.append("<div><h2>Top destinations by bytes</h2><div class='card'>" +
                 bars([(d, round(nb / 1e6, 1)) for d, _, nb in S["dsts_bytes"][:12]],
                      "#d29922", 560, unit="MB") + "<div class='meta'>values in MB</div></div></div>")
        b.append("</div>")

    b.append("<h2>Top risk sources</h2><table><tr><th>Risk</th><th>Source</th>"
             "<th>Class</th><th>Sessions</th><th>Ports</th><th>Flags</th>"
             "<th>First seen</th></tr>")
    for d in D[:12]:
        tags = "".join(f"<span class='tag {'red' if f in ('mass_scan','wide_sweep','credential_attack','outbound_anomaly') else 'org'}'>{esc(f)}</span>" for f in d["flags"])
        b.append(f"<tr><td class='risk {risk_cls(d['risk'])}'>{d['risk']:.1f}</td>"
                 f"<td><a href='/investigate/{esc(d['src'])}' class='mono'>{esc(d['src'])}</a></td>"
                 f"<td>{esc(d['label'])}</td><td>{d['sessions']:,}</td>"
                 f"<td>{d['uniq_dports']}</td><td>{tags}</td>"
                 f"<td class='meta'>{esc(d['first_seen'])}</td></tr>")
    b.append("</table>")

    dmap = {d["src"]: d for d in D}
    b.append("<h2>Campaigns</h2><table><tr><th>Class</th><th>Service</th>"
             "<th>Sources</th><th>Sessions</th><th>Bytes</th><th>Examples</th></tr>")
    for c in R["campaigns"][:8]:
        b.append(f"<tr><td>{esc(c['label'])}</td><td>{esc(c['service'])}</td>"
                 f"<td>{c['sources']}</td><td>{c['sessions']:,}</td>"
                 f"<td>{c['bytes']/1e6:.1f} MB</td>"
                 f"<td>{ip_chips(c['examples'], dmap)}</td></tr>")
    b.append("</table>")

    if C:
        b.append("<h2>ML classification</h2>")
        b.append(f"<div class='sub'>Rule-derived weak labels · "
                 f"macro F1 {C['multiclass']['macro_f1']:.2f} · "
                 f"ROC-AUC {C['binary']['roc_auc']:.3f} · "
                 f"<a href='/classification'>open classifier →</a></div>")
        b.append("<table><tr><th>Rank</th><th>Source</th><th>Predicted</th>"
                 "<th>p(attack)</th><th>Confidence</th><th>Rule label</th></tr>")
        for x in C["predictions"][:8]:
            b.append(f"<tr><td>{x['rank']}</td>"
                     f"<td><a class='mono' href='/investigate/{esc(x['src'])}'>{esc(x['src'])}</a></td>"
                     f"<td><code>{esc(x['predicted'])}</code></td>"
                     f"<td>{x['p_attack']:.1%}</td>"
                     f"<td>{esc(x['confidence'])}</td>"
                     f"<td>{esc(x['rule_label'])}</td></tr>")
        b.append("</table>")

    if M:
        bd = M["binary_detector"]
        b.append("<h2>Model snapshot</h2><div class='kpis'>")
        for n, l in [(f"{bd['precision']:.3f}", "detector precision"),
                     (f"{bd['recall']:.3f}", "detector recall"),
                     (f"{M['multiclass']['macro_f1']:.3f}", "macro F1"),
                     (f"{M['markov_next_stage']['accuracy']:.3f}", "Markov acc")]:
            b.append(f"<div class='kpi'><div class='n'>{n}</div><div class='l'>{l}</div></div>")
        b.append("</div><p class='meta'><a href='/models'>full model report →</a></p>")
    return layout("Overview", "".join(b), "overview")


CLASS_INFO = {
    "background": ("Routine", "Low-signal traffic that looks like ordinary activity."),
    "port_scan": ("Port scan", "Many destination ports touched in a short window."),
    "enumeration": ("Enumeration", "Probes many services or targets with low per-target volume."),
    "credential_attack": ("Credential attack", "Repeated authentication attempts against one service."),
    "flood": ("Flood / high rate", "Abnormally high session rate."),
    "beacon": ("Periodic beacon", "Regular, low-jitter check-ins to the same endpoint."),
    "outbound_anomaly": ("Outbound anomaly", "Unusual outbound volume or destination."),
}

CLASS_TONE = {
    "credential_attack": "red", "flood": "red", "outbound_anomaly": "red",
    "port_scan": "org", "enumeration": "org", "beacon": "org",
    "background": "",
}


def class_name(label):
    return CLASS_INFO.get(label, (str(label).replace("_", " ").title(), ""))[0]


SOURCES_JS = """
(function(){
 const D = window.__SRC_DATA__ || [];
 const INFO = window.__SRC_INFO__ || {};
 const FLAG = window.__FLAG_DESC__ || {};
 const $ = (id) => document.getElementById(id);
 const q = $('sq'), lab = $('slab'), risk = $('srisk'), sort = $('ssort'), hide = $('shide');
 const tbody = $('srows');
 let page = 1;
 const PER = 100;

 function esc(v){ return String(v == null ? '' : v).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
 function fmt(n){ return Number(n || 0).toLocaleString(); }
 function band(r){ return r >= 30 ? 'hi' : (r >= 18 ? 'md' : 'lo'); }
 function tone(label){ return ({credential_attack:'red',flood:'red',outbound_anomaly:'red',port_scan:'org',enumeration:'org',beacon:'org'})[label] || ''; }
 function info(label){ return INFO[label] || [String(label||'').replace(/_/g,' '), '']; }

 function match(d){
   if (hide.checked && d.label === 'background') return false;
   if (lab.value && d.label !== lab.value) return false;
   if (d.risk < (parseFloat(risk.value) || 0)) return false;
   const s = q.value.trim().toLowerCase();
   if (!s) return true;
   const hay = [d.src, d.country, d.label, info(d.label)[0], d.top, d.svc, (d.flags||[]).join(' ')]
     .join(' ').toLowerCase();
   return hay.indexOf(s) >= 0;
 }

 function sorted(rows){
   const key = sort.value;
   return rows.sort(function(a, b){
     if (key === 'sessions') return b.sessions - a.sessions || b.risk - a.risk;
     if (key === 'ports') return b.ports - a.ports || b.risk - a.risk;
     if (key === 'recent') return String(b.last||'').localeCompare(String(a.last||''));
     if (key === 'src') return String(a.src).localeCompare(String(b.src), undefined, {numeric:true});
     return b.risk - a.risk || b.sessions - a.sessions;
   });
 }

 function render(){
   const rows = sorted(D.filter(match));
   const pages = Math.max(1, Math.ceil(rows.length / PER));
   if (page > pages) page = pages;
   const start = (page - 1) * PER;
   const chunk = rows.slice(start, start + PER);
   tbody.innerHTML = chunk.length ? chunk.map(function(d){
     const ci = info(d.label);
     const flags = (d.flags || []).map(function(f){
       return '<span class="tag" title="' + esc(FLAG[f] || '') + '">' + esc(f) + '</span>';
     }).join(' ');
     const src = encodeURIComponent(d.src);
     return '<tr>' +
       '<td><span class="badge ' + band(d.risk) + '">' + Number(d.risk).toFixed(1) + '</span></td>' +
       '<td><a class="mono" href="/investigate/' + src + '">' + esc(d.src) + '</a></td>' +
       '<td>' + esc(d.country || '—') + '</td>' +
       '<td><span class="tag ' + tone(d.label) + '" title="' + esc(ci[1]) + '">' + esc(ci[0]) + '</span></td>' +
       '<td class="num">' + fmt(d.sessions) + '</td>' +
       '<td class="num">' + fmt(d.ports) + '</td>' +
       '<td class="mono">' + esc(d.top || '—') + ' <span class="meta">' + esc(d.svc || '') + '</span></td>' +
       '<td>' + (flags || '<span class="meta">—</span>') + '</td>' +
       '<td class="meta mono">' + esc(d.first || '') + '</td>' +
       '<td class="meta mono">' + esc(d.last || '') + '</td>' +
       '<td class="rowacts"><a href="/investigate/' + src + '">open case</a>' +
         '<a href="/events?src=' + src + '">sessions</a></td>' +
       '</tr>';
   }).join('') : '<tr><td colspan="11" class="emptyrow">No sources match these filters.</td></tr>';

   $('sshown').textContent = fmt(rows.length);
   $('sfrom').textContent = rows.length ? fmt(start + 1) : '0';
   $('sto').textContent = fmt(Math.min(start + PER, rows.length));
   $('spage').textContent = 'Page ' + page + ' of ' + pages;
   $('sprev').disabled = page <= 1;
   $('snext').disabled = page >= pages;
   document.querySelectorAll('.classchip').forEach(function(b){
     b.classList.toggle('on', (b.getAttribute('data-label') || '') === lab.value);
   });
 }

 function reset(){ page = 1; render(); }
 q.addEventListener('input', reset);
 lab.addEventListener('change', reset);
 risk.addEventListener('input', function(){ $('srv').textContent = risk.value; reset(); });
 sort.addEventListener('change', reset);
 hide.addEventListener('change', reset);
 $('sprev').addEventListener('click', function(){ if (page > 1){ page--; render(); } });
 $('snext').addEventListener('click', function(){ page++; render(); });
 document.querySelectorAll('.classchip').forEach(function(b){
   b.addEventListener('click', function(){
     lab.value = b.getAttribute('data-label') || '';
     reset();
   });
 });
 $('scsv').addEventListener('click', function(){
   const rows = sorted(D.filter(match));
   const head = ['src','country','class','risk','sessions','unique_ports','top_port','top_service','flags','first_seen','last_seen'];
   const lines = [head.join(',')];
   rows.forEach(function(d){
     const vals = [d.src, d.country, d.label, d.risk, d.sessions, d.ports, d.top, d.svc, (d.flags||[]).join('|'), d.first, d.last];
     lines.push(vals.map(function(v){ return '"' + String(v == null ? '' : v).replace(/"/g, '""') + '"'; }).join(','));
   });
   const blob = new Blob([lines.join('\\n')], {type: 'text/csv;charset=utf-8'});
   const a = document.createElement('a');
   a.href = URL.createObjectURL(blob);
   a.download = 'velma-sources.csv';
   document.body.appendChild(a); a.click(); a.remove();
   setTimeout(function(){ URL.revokeObjectURL(a.href); }, 1000);
 });
 render();
})();
"""


def page_sources(R):
    D = R["dossiers"]
    data = [{
        "src": d["src"],
        "country": d.get("country") or "",
        "label": d["label"],
        "risk": float(d["risk"]),
        "sessions": int(d.get("sessions") or 0),
        "ports": int(d.get("uniq_dports") or 0),
        "bytes": int(d.get("bytes") or 0),
        "top": str(d.get("top_port") or ""),
        "svc": str(d.get("top_port_service") or ""),
        "flags": list(d.get("flags") or []),
        "first": d.get("first_seen") or "",
        "last": d.get("last_seen") or "",
    } for d in D]
    counts = collections.Counter(d["label"] for d in D)
    flagged = sum(1 for d in D if d["label"] != "background")
    high = sum(1 for d in D if float(d["risk"]) >= 30)
    medium = sum(1 for d in D if 18 <= float(d["risk"]) < 30)
    sessions = sum(int(d.get("sessions") or 0) for d in D)
    countries = len({d.get("country") for d in D if d.get("country")})
    meta = R.get("meta") or {}

    chips = [f"<button class='classchip' data-label=''>All <b>{len(D):,}</b></button>"]
    for label, n in sorted(counts.items(), key=lambda x: (-x[1], x[0])):
        chips.append(
            f"<button class='classchip' data-label='{esc(label)}' "
            f"title='{esc(CLASS_INFO.get(label, ('', ''))[1])}'>"
            f"{esc(class_name(label))} <b>{n:,}</b></button>"
        )
    opts = "".join(
        f"<option value='{esc(label)}'>{esc(class_name(label))} ({n:,})</option>"
        for label, n in sorted(counts.items(), key=lambda x: (-x[1], x[0]))
    )

    body = f"""
<div class='pagehead'>
  <div><h1>Sources</h1>
    <div class='sub'>One row per external IP seen in the PAN-OS traffic log. Sort, filter, then open the dossier or the raw sessions.</div></div>
  <div><a class='btn ghost' href='/api/sources'>JSON API</a>
       <a class='btn ghost' href='/events.csv'>All sessions CSV</a></div>
</div>
<div class='statusline'>
  <span><b>{esc(str(meta.get('start') or ''))}</b> → <b>{esc(str(meta.get('end') or ''))}</b></span>
  <span><b>{len(D):,}</b> observed</span>
  <span><b>{flagged:,}</b> flagged (non-routine)</span>
  <span><b>{high:,}</b> high risk · <b>{medium:,}</b> medium</span>
</div>

<div class='figures'>
  <div><b>{len(D):,}</b><span>sources</span></div>
  <div><b>{flagged:,}</b><span>need review</span></div>
  <div><b>{sessions:,}</b><span>sessions</span></div>
  <div><b>{countries:,}</b><span>countries</span></div>
</div>

<details class='how'>
  <summary>Where this data comes from &amp; how to read it</summary>
  <div class='howgrid'>
    <div><h3>Pipeline</h3>
      <p class='meta'>PAN-OS TRAFFIC export → <code>tools/pan_research.py</code> → <code>research.json</code>
      → <code>tools/import_analysis.py</code> → SQLite <code>sources</code> table. This page reads the
      single active run, so the dates above are the log window, not when the page was loaded.</p></div>
    <div><h3>Columns</h3>
      <ul class='howlist'>
        <li><b>Risk</b> — rule-based score 0–100. High ≥ 30, medium 18–29.9, low &lt; 18.
            It is an inference, not proof of compromise.</li>
        <li><b>Class</b> — the behavioural label behind the score; <code>Routine</code>
            means no strong signal was found.</li>
        <li><b>Flags</b> — the individual signals that fired. Hover a flag for its meaning.</li>
        <li><b>Sessions / ports</b> — observed PAN-OS sessions and unique destination ports.</li>
      </ul></div>
    <div><h3>Drill down</h3>
      <p class='meta'><em>dossier</em> shows the full picture for one IP, <em>case</em> shows the
      behavioural verdict, and <em>sessions</em> opens the raw rows. Machine-readable data is at
      <a href='/api/sources'>/api/sources</a>; the full log export is <a href='/events.csv'>/events.csv</a>.</p></div>
  </div>
</details>

<div class='chips' id='schips'>{''.join(chips)}</div>

<div class='toolbar'>
  <input id='sq' type='search' placeholder='Search IP, country, service or flag'>
  <select id='slab'><option value=''>All classes</option>{opts}</select>
  <label class='rangebox'>min risk <input id='srisk' type='range' min='0' max='60' value='0' step='1'><b id='srv'>0</b></label>
  <select id='ssort'>
    <option value='risk'>Risk: high → low</option>
    <option value='sessions'>Sessions: high → low</option>
    <option value='ports'>Unique ports: high → low</option>
    <option value='recent'>Most recently seen</option>
    <option value='src'>Source IP</option>
  </select>
  <label class='switch'><input id='shide' type='checkbox' checked> Hide routine sources</label>
  <button class='btn ghost' id='scsv' type='button'>Export filtered CSV</button>
</div>
<div class='legendline'>
  <span><i class='dot hi'></i> high ≥ 30</span>
  <span><i class='dot md'></i> medium 18–29.9</span>
  <span><i class='dot lo'></i> low &lt; 18</span>
  <span>Showing <b id='sfrom'>0</b>–<b id='sto'>0</b> of <b id='sshown'>0</b> matching</span>
</div>

<table>
  <thead><tr>
    <th title='Rule-based 0–100 score. High ≥ 30, medium ≥ 18.'>Risk</th>
    <th>Source</th><th>Country</th>
    <th title='Behavioural label from the rules; hover a class chip for its meaning.'>Class</th>
    <th class='num' title='Sessions observed from this source in the active run.'>Sessions</th>
    <th class='num' title='Distinct destination ports contacted.'>Ports</th>
    <th>Top port</th>
    <th title='Individual signals behind the class. Hover for the definition.'>Flags</th>
    <th>First seen</th><th>Last seen</th><th>Open</th>
  </tr></thead>
  <tbody id='srows'><tr><td colspan='11' class='emptyrow'>Loading…</td></tr></tbody>
</table>
<div class='pager'>
  <button class='btn ghost' id='sprev' type='button'>← Prev</button>
  <button class='btn ghost' id='snext' type='button'>Next →</button>
  <span class='pg' id='spage'>Page 1</span>
</div>
<script>window.__SRC_DATA__={json.dumps(data)};window.__SRC_INFO__={json.dumps(CLASS_INFO)};window.__FLAG_DESC__={json.dumps(FLAG_DESC)};{SOURCES_JS}</script>
"""
    return layout("Sources", body, "sources")


def source_detail(R, ev, ip, qs, C=None, B=None, embed=False):
    """Detailed evidence for one source. `embed` omits the page title and triage."""
    d = next((x for x in R["dossiers"] if x["src"] == ip), None)
    if not d:
        return ""
    tags = "".join(f"<span class='tag {'red' if f in ('mass_scan','wide_sweep','credential_attack','outbound_anomaly') else 'org'}'>{esc(f)}</span>" for f in d["flags"])
    b = []
    if not embed:
        b += [f"<h1 class='mono'>{esc(d['src'])}</h1>",
              f"<div class='sub'>{esc(d['country'])} · {esc(d['label'])} · "
              f"<span class='risk {risk_cls(d['risk'])}'>risk {d['risk']:.1f}</span> · {tags}</div>"]

    b.append("<div class='kpis'>")
    for n, l in [(f"{d['sessions']:,}", "sessions"),
                 (f"{d['bytes']/1e6:.2f} MB", "bytes"),
                 (d["uniq_dports"], "unique ports"),
                 (f"{d['port_entropy']}", "port entropy"),
                 (f"{d['max_rate_60s']}/min", "peak rate"),
                 (d["duration_min"], "minutes active")]:
        b.append(f"<div class='kpi'><div class='n'>{n}</div><div class='l'>{l}</div></div>")
    b.append("</div>")

    case = next((x for x in (B or {}).get("cases", []) if x["src"] == ip), None)
    prediction = next((x for x in C["predictions"] if x["src"] == ip), None) if C else None
    if case and not embed:
        b.append(triage_panel(case, prediction))

    fs = str(d.get("first_seen") or "")
    ls = str(d.get("last_seen") or "")
    xl = (fs[11:16] or "start", ls[11:16] or "end") if fs and ls else None
    b.append("<h2>Activity timeline (per minute)</h2><div class='card'>" +
             sparkline(d.get("series", []), h=125, xlabels=xl, ylabel="sessions / min") +
             f"<div class='meta'>{esc(d['first_seen'])} → {esc(d['last_seen'])} · "
             f"peak {max((c for _, c in d.get('series', [])), default=0)} sessions in one minute</div></div>")

    if d["chain"]:
        b.append("<h2>Attack chain</h2><div class='steps'>")
        for c in d["chain"]:
            b.append(f"<div class='step'><b>{esc(c['stage'])}</b><br>"
                     f"<span class='pill'>{esc(c['first'])} · {c['n']} events</span></div>")
        b.append("</div>")

    b.append("<div class='grid2'>")
    b.append("<div><h3>Top ports</h3><table><tr><th>Port</th><th>Service</th><th>Sessions</th></tr>")
    for p, n in d["top_ports"]:
        b.append(f"<tr><td class='mono'>{esc(p)}</td><td>{esc(SERVICE.get(p, ''))}</td><td>{n}</td></tr>")
    b.append("</table></div>")
    b.append("<div><h3>Applications</h3><table><tr><th>App-ID</th><th>Sessions</th></tr>")
    for a, n in d["top_apps"]:
        b.append(f"<tr><td>{esc(a)}</td><td>{n}</td></tr>")
    b.append("</table></div></div>")

    b.append("<div class='grid2'>")
    b.append("<div><h3>Session end reasons</h3><table><tr><th>Reason</th><th>Count</th></tr>")
    for k, v in list(d["end_reasons"].items())[:8]:
        b.append(f"<tr><td class='mono'>{esc(k)}</td><td>{v}</td></tr>")
    b.append("</table></div>")
    b.append("<div><h3>Protocols / actions</h3><table><tr><th>Key</th><th>Count</th></tr>")
    for k, v in list(d["protos"].items()) + list(d["actions"].items()):
        b.append(f"<tr><td class='mono'>{esc(k)}</td><td>{v}</td></tr>")
    b.append("</table></div></div>")

    if d["beacons"]:
        b.append("<h2>Periodic behaviour</h2><table><tr><th>Destination</th><th>Port</th>"
                 "<th>Events</th><th>Mean interval</th><th>CV</th></tr>")
        for x in d["beacons"]:
            b.append(f"<tr><td class='mono'>{esc(x['dst'])}</td><td>{esc(x['dport'])}</td>"
                     f"<td>{x['n']}</td><td>{x['mean_s']} s</td><td>{x['cv']}</td></tr>")
        b.append("</table>")

    if d.get("top_dst"):
        b.append("<h2>Top destinations</h2><table><tr><th>Destination</th>"
                 "<th>Sessions</th><th></th></tr>")
        for dst, n in d["top_dst"]:
            b.append(f"<tr><td class='mono'>{esc(dst)}</td><td>{n:,}</td>"
                     f"<td><a href='/events?src={esc(ip)}&amp;dst={esc(dst)}'>events →</a></td></tr>")
        b.append("</table>")

    if d["flags"]:
        b.append("<h2>Risk factors</h2><table><tr><th>Flag</th><th>Meaning</th></tr>")
        for f in d["flags"]:
            b.append(f"<tr><td><code>{esc(f)}</code></td>"
                     f"<td class='meta'>{esc(FLAG_DESC.get(f, ''))}</td></tr>")
        b.append("</table>")

    if C:
        cp = next((x for x in C["predictions"] if x["src"] == ip), None)
        if cp:
            b.append("<h2>ML classification for this source</h2>")
            b.append("<div class='kpis'>")
            for n, l in [(esc(cp['predicted']), "predicted class"),
                         (f"{cp['p_attack']:.1%}", "p(attack)"),
                         (esc(cp['confidence']), "confidence"),
                         (f"{cp['risk']:.1f}", "rule risk")]:
                b.append(f"<div class='kpi'><div class='n'>{n}</div>"
                         f"<div class='l'>{l}</div></div>")
            b.append("</div>")
            b.append("<table><tr><th>Why the classifier ranked it here</th>"
                     "<th>Value</th><th>Direction</th></tr>")
            for r in cp.get("reasons", []):
                b.append(f"<tr><td>{esc(r['label'])}</td>"
                         f"<td class='mono'>{esc(r['value'])}</td>"
                         f"<td>{esc(r['direction'])}</td></tr>")
            b.append("</table>")
            b.append(f"<p class='meta'><a href='/classification?q={esc(ip)}'>"
                     "open in classifier →</a></p>")

    rows = ev.get(ip, [])
    try:
        page = max(1, int((qs.get("page") or ["1"])[0]))
    except ValueError:
        page = 1
    per = 200
    pages = max(1, (len(rows) + per - 1) // per)
    page = min(page, pages)
    chunk = rows[(page - 1) * per: page * per]
    b.append(f"<h2>Full session log — {len(rows):,} sessions, page {page}/{pages}</h2>")
    b.append("<div style='margin:8px 0'>")
    if page > 1:
        b.append(f"<a href='/investigate/{esc(ip)}?page={page-1}'>← prev</a>")
    if page < pages:
        b.append(f"<a href='/investigate/{esc(ip)}?page={page+1}' style='margin-left:14px'>next →</a>")
    b.append("</div>")
    b.append("<table><tr><th>time</th><th>destination</th><th>dport</th><th>sport</th>"
             "<th>proto</th><th>app</th><th>action</th><th>bytes</th>"
             "<th>elapsed</th><th>end</th><th>rule</th></tr>")
    for e in chunk:
        ts, dst, dport, sport, proto, app, action, nbytes, elapsed, end, rule = e
        t = datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")
        b.append(f"<tr><td class='mono'>{t}</td><td class='mono'>{esc(dst)}</td>"
                 f"<td class='mono'>{esc(dport)}</td><td class='mono'>{esc(sport)}</td>"
                 f"<td>{esc(proto)}</td><td>{esc(app)}</td><td>{esc(action)}</td>"
                 f"<td>{nbytes:,}</td><td>{elapsed}</td>"
                 f"<td class='mono'>{esc(end)}</td><td class='mono'>{esc(rule)}</td></tr>")
    b.append("</table>")
    if not embed:
        b.append(f"<p class='meta'><a href='/events?src={esc(ip)}'>open in Session Explorer</a> · "
                 f"<a href='/sources'>← back to sources</a></p>")
    return "".join(b)


def page_source(R, ev, ip, qs, C=None, B=None):
    body = source_detail(R, ev, ip, qs, C, B)
    if not body:
        return layout("Not found", "<h1>Source not found</h1>", "")
    return layout(f"{ip}", body, "sources")


def page_traffic(R, S):
    D = R["dossiers"]
    b = ["<h1>Traffic Breakdown</h1>",
         f"<div class='sub'>Aggregated from {sum(1 for _ in S['ports']):,} destination ports · "
         f"every session in the export</div>"]
    b.append("<div class='kpis'>")
    for n, l in [(f"{sum(x[1] for x in S['ports']):,}", "sessions"),
                 (fmt_bytes(S["total_bytes"]), "bytes"),
                 (f"{len(S['ports']):,}", "destination ports"),
                 (f"{len(S['dsts']):,}", "destinations"),
                 (f"{len(S['apps']):,}", "App-IDs"),
                 (f"{len(S['protos']):,}", "protocols")]:
        b.append(f"<div class='kpi'><div class='n'>{n}</div><div class='l'>{l}</div></div>")
    b.append("</div>")

    b.append("<div class='grid2'>")
    b.append("<div><h2>Top destination ports</h2><div class='card'>" +
             bars([(f"{p} {SERVICE.get(p, '')}".strip(), n) for p, n, _, _ in S["ports"][:25]],
                  width=560, unit="sessions") +
             "</div></div>")
    b.append("<div><h2>Top applications</h2><div class='card'>" +
             bars([(a or "(none)", n) for a, n in S["apps"].most_common(25)], "#bc8cff", 560,
                  unit="sessions") +
             "</div></div>")
    b.append("</div>")

    b.append("<h2>Top destinations by bytes</h2><div class='card'>" +
             bars([(d, round(nb / 1e6, 2)) for d, _, nb in S["dsts_bytes"][:15]], "#3fb950", 1100,
                  unit="MB") +
             "<div class='meta'>values in MB</div></div>")

    b.append("<div class='grid2'>")
    b.append("<div><h3>IP protocols</h3><div class='card'>" +
             bars(list(S["protos"].most_common(10)), "#d29922", 560, unit="sessions") + "</div></div>")
    b.append("<div><h3>Actions</h3><div class='card'>" +
             bars(list(S["actions"].most_common(10)), "#f85149", 560, unit="sessions") + "</div></div>")
    b.append("</div>")
    b.append("<div class='grid2'>")
    b.append("<div><h3>Session end reasons</h3><div class='card'>" +
             bars(list(S["ends"].most_common(10)), "#58a6ff", 560, unit="sessions") + "</div></div>")
    b.append("<div><h3>Security rules</h3><div class='card'>" +
             bars(list(S["rules"].most_common(10)), "#bc8cff", 560, unit="sessions") + "</div></div>")
    b.append("</div>")

    b.append("<h2>Port table</h2><table><tr><th>Port</th><th>Service</th>"
             "<th>Sessions</th><th>Bytes</th><th>Sources</th><th></th></tr>")
    for p, n, nb, ns in S["ports"][:60]:
        b.append(f"<tr><td class='mono'>{esc(p)}</td><td>{esc(SERVICE.get(p, ''))}</td>"
                 f"<td>{n:,}</td><td>{fmt_bytes(nb)}</td><td>{ns:,}</td>"
                 f"<td><a href='/events?dport={urllib.parse.quote(str(p))}'>events →</a></td></tr>")
    b.append("</table>")

    b.append("<h2>Destination table</h2><table><tr><th>Destination</th>"
             "<th>Sessions</th><th>Bytes</th><th></th></tr>")
    for d, n, nb in S["dsts"][:60]:
        b.append(f"<tr><td class='mono'>{esc(d)}</td><td>{n:,}</td><td>{fmt_bytes(nb)}</td>"
                 f"<td><a href='/events?dst={urllib.parse.quote(d)}'>events →</a></td></tr>")
    b.append("</table>")
    return layout("Traffic", "".join(b), "traffic")


def page_timeline(R, S):
    mins = S["minutes"]
    b = ["<h1>Timeline</h1>",
         f"<div class='sub'>{len(mins):,} active minutes · "
         f"{esc(mins[0][0])} → {esc(mins[-1][0])}</div>"] if mins else ["<h1>Timeline</h1><p class='meta'>no data</p>"]
    if not mins:
        return layout("Timeline", "".join(b), "timeline")

    peak = max(mins, key=lambda x: x[1])
    peakb = max(mins, key=lambda x: x[2])
    b.append("<div class='kpis'>")
    for n, l in [(f"{peak[1]:,}", "peak sessions/min"),
                 (peak[0], "peak minute"),
                 (fmt_bytes(peakb[2]), "peak bytes/min"),
                 (f"{sum(x[1] for x in mins):,}", "sessions total"),
                 (f"{max(x[3] for x in mins):,}", "max sources/min")]:
        b.append(f"<div class='kpi'><div class='n'>{n}</div><div class='l'>{l}</div></div>")
    b.append("</div>")

    xl = (mins[0][0][5:], mins[len(mins)//2][0][5:], mins[-1][0][5:])
    b.append("<h2>Sessions per minute</h2><div class='card'>" +
             sparkline([(i, m[1]) for i, m in enumerate(mins)], h=135,
                       xlabels=xl, ylabel="sessions / min") +
             f"<div class='meta'>max {peak[1]:,}/min · average "
             f"{sum(m[1] for m in mins)/len(mins):,.1f}/min</div></div>")
    b.append("<h2>Bytes per minute</h2><div class='card'>" +
             sparkline([(i, m[2]) for i, m in enumerate(mins)], h=135, color="#3fb950",
                       xlabels=xl, ylabel="bytes / min") +
             f"<div class='meta'>peak {fmt_bytes(peakb[2])} in {esc(peakb[0])}</div></div>")
    b.append("<h2>Unique sources per minute</h2><div class='card'>" +
             sparkline([(i, m[3]) for i, m in enumerate(mins)], h=125, color="#bc8cff",
                       xlabels=xl, ylabel="unique sources") + "</div>")

    b.append("<h2>Peak minutes</h2><table><tr><th>Minute</th><th>Sessions</th>"
             "<th>Bytes</th><th>Sources</th><th></th></tr>")
    for k, n, nb, ns in sorted(mins, key=lambda x: -x[1])[:20]:
        b.append(f"<tr><td class='mono'>{esc(k)}</td><td>{n:,}</td>"
                 f"<td>{fmt_bytes(nb)}</td><td>{ns:,}</td>"
                 f"<td><a href='/events?q={urllib.parse.quote(k)}'>events →</a></td></tr>")
    b.append("</table>")
    return layout("Timeline", "".join(b), "timeline")


STAGES = [
    ("Recon / scanning", ["port_scan", "enumeration"],
     "T1595 Active Scanning · T1046 Network Service Discovery"),
    ("Credential access", ["credential_attack"],
     "T1110 Brute Force · T1078 Valid Accounts"),
    ("Exploitation", [],
     "T1190 Exploit Public-Facing Application"),
    ("Payload / malware", [],
     "T1105 Ingress Tool Transfer · T1204 User Execution"),
    ("Inbound bot check-ins", ["inbound_beacon"],
     "periodic inbound sessions; not evidence of C2"),
    ("Command & control", ["beacon", "outbound_anomaly"],
     "T1071 Application Layer Protocol · T1571 Non-Standard Port"),
    ("Denial of service", ["flood"],
     "T1498 Network Denial of Service"),
    ("Background noise", ["background"],
     "benign / unrelated traffic"),
]

FLAG_DESC = {
    "fast_scan": "many distinct destination ports inside one 60-second window",
    "wide_sweep": "very high unique-port count across the session",
    "mass_scan": "sustained high-volume scan across many ports",
    "credential_attack": "repeated authentication attempts against one service",
    "beacon": "low-jitter periodic sessions to the same endpoint",
    "flood": "abnormally high session rate",
    "enumeration": "many destinations / ports with low per-target volume",
    "outbound_anomaly": "unusual outbound volume or destination",
    "periodic": "regular inter-arrival timing",
    "long_session": "session held open far longer than typical",
}


def page_matrix(R):
    D = R["dossiers"]
    classes = collections.defaultdict(list)
    for d in D:
        inbound = d["label"] == "beacon" and d.get("inbound")
        classes["inbound_beacon" if inbound else d["label"]].append(d)
    b = ["<h1>Attack Matrix</h1>",
         "<div class='sub'>Observed behaviour mapped to attack stages and MITRE ATT&amp;CK "
         "techniques. Bars show session volume.</div>"]
    b.append("<table><tr><th>Stage</th><th>Observed classes</th><th>Sources</th>"
             "<th>Sessions</th><th>Bytes</th><th>Top sources</th><th>ATT&amp;CK</th></tr>")
    total_sessions = sum(d["sessions"] for d in D)
    for stage, labels, attck in STAGES:
        members = [d for lab in labels for d in classes.get(lab, [])]
        if not members:
            b.append(f"<tr><td><b>{esc(stage)}</b></td><td class='meta'>not observed</td>"
                     f"<td>0</td><td>0</td><td>0</td>"
                     f"<td class='meta'>requires THREAT / IDS telemetry</td>"
                     f"<td class='meta'>{esc(attck)}</td></tr>")
            continue
        nsess = sum(x["sessions"] for x in members)
        nb = sum(x["bytes"] for x in members)
        top = sorted(members, key=lambda x: -x["risk"])[:5]
        links = " ".join(f"<a class='mono' href='/investigate/{esc(x['src'])}'>{esc(x['src'])}</a>"
                         for x in top)
        b.append(f"<tr><td><b>{esc(stage)}</b></td>"
                 f"<td>{esc(', '.join(labels))}</td>"
                 f"<td>{len(members):,} <span class='meta'>({pct(len(members), len(D))})</span></td>"
                 f"<td>{nsess:,} <span class='meta'>({pct(nsess, total_sessions)})</span></td>"
                 f"<td>{fmt_bytes(nb)}</td><td>{links}</td>"
                 f"<td class='meta'>{esc(attck)}</td></tr>")
    b.append("</table>")
    b.append("<div class='note'>Exploitation and payload stages need THREAT logs, IDS alerts "
             "or T-Pot payload capture. This export is TRAFFIC-only, so those rows stay empty "
             "rather than being guessed.</div>")

    b.append("<h2>Behaviour breakdown</h2><div class='card'>" +
             bars([(k, len(v)) for k, v in sorted(classes.items(), key=lambda x: -len(x[1]))], unit="sources") +
             "</div>")

    flags = collections.Counter()
    for d in D:
        for f in d["flags"]:
            flags[f] += 1
    b.append("<h2>Risk flags</h2><table><tr><th>Flag</th><th>Sources</th><th>Meaning</th></tr>")
    for f, n in flags.most_common():
        b.append(f"<tr><td><code>{esc(f)}</code></td><td>{n:,}</td>"
                 f"<td class='meta'>{esc(FLAG_DESC.get(f, ''))}</td></tr>")
    b.append("</table>")
    return layout("Attack Matrix", "".join(b), "matrix")


def auto_span(score):
    color = "#f85149" if score >= 70 else ("#d29922" if score >= 40 else "#3fb950")
    return f"<span style='color:{color};font-weight:600'>{score}</span>"


AUTH_PORTS = {"21", "22", "23", "25", "110", "143", "445", "1433",
              "3306", "3389", "5900", "5985", "5986"}
WEB_APPS = {"ssl", "web-browsing", "http", "https"}
SVC_NAME = {"rdp": "RDP", "smb": "SMB", "ssh": "SSH", "ftp": "FTP",
            "vnc": "VNC", "mssql": "MSSQL", "sip": "SIP", "telnet": "Telnet",
            "mysql": "MySQL", "http": "HTTP", "https": "HTTPS"}


def _median(vals):
    vals = sorted(vals)
    if not vals:
        return 0.0
    mid = len(vals) // 2
    return float(vals[mid]) if len(vals) % 2 else (vals[mid - 1] + vals[mid]) / 2.0


def _hunt_stats(rows):
    ts = [r[0] for r in rows]
    span = max(ts) - min(ts) if len(ts) > 1 else 0
    ports = collections.Counter(str(r[2]) for r in rows)
    apps = collections.Counter((r[5] or "unknown") for r in rows)
    ends = collections.Counter((r[9] or "unknown") for r in rows)
    gaps = sorted(ts[i + 1] - ts[i] for i in range(len(ts) - 1))
    med = _median(gaps) if gaps else 0
    mean = sum(gaps) / len(gaps) if gaps else 0
    var = sum((g - mean) ** 2 for g in gaps) / len(gaps) if gaps else 0
    cv = (var ** 0.5 / mean) if mean else 0
    top_port, top_n = ports.most_common(1)[0] if ports else ("-", 0)
    return {
        "sessions": len(rows), "span": span, "ports": ports, "apps": apps,
        "ends": ends, "median": med, "cv": cv,
        "bytes": sum(r[7] for r in rows),
        "top_port": top_port, "top_n": top_n,
        "top_share": (100.0 * top_n / len(rows)) if rows else 0,
        "top_app": apps.most_common(1)[0][0] if apps else "",
    }


def _hunt_samples(rows, n=8):
    if len(rows) > n:
        head = rows[:n // 2]
        tail = rows[-(n - len(head)):]
        picked = head + tail
    else:
        picked = rows
    out = []
    for e in picked:
        out.append({
            "t": datetime.datetime.fromtimestamp(e[0]).strftime("%H:%M:%S"),
            "dport": str(e[2]), "app": e[5] or "",
            "bytes": e[7], "elapsed": e[8], "end": e[9] or "",
        })
    return out


def _hunt_service(st):
    auth = [p for p in st["ports"] if p in AUTH_PORTS]
    port = max(auth, key=lambda p: st["ports"][p]) if auth else st["top_port"]
    name = SERVICE.get(port) or st["top_app"] or "service"
    return SVC_NAME.get(name.lower(), name.upper() if len(name) <= 4 else name)


def _hunt_kind(st, verdict):
    v = verdict.lower()
    if "outbound" in v:
        return "outbound"
    top_app = st["top_app"].lower()
    ports = set(st["ports"])
    if "5060" in ports or "sip" in top_app:
        return "flood"
    if len(ports) >= 20:
        return "scan"
    if st["cv"] <= 0.3 and st["sessions"] >= 5 and st["span"] >= 600 \
            and len(ports) <= 3:
        return "beacon"
    if ports & AUTH_PORTS:
        return "auth"
    if "outbound" in v:
        return "outbound"
    if any(a in WEB_APPS for a in st["apps"]):
        return "console"
    return "probe"


def _hunt_phase_node(chunk, i, kind=None):
    st = _hunt_stats(chunk)
    kind = kind or _hunt_kind(st, "")
    svc = _hunt_service(st)
    if kind == "scan":
        title = f"Port sweep · {len(st['ports']):,} ports"
    elif kind == "auth":
        title = f"{svc} credential attempts"
    elif kind == "console":
        title = "TLS console / web activity"
    elif kind == "beacon":
        title = "Scheduled check-in"
    elif kind == "flood":
        title = "SIP / UDP flood"
    elif kind == "outbound":
        title = "Outbound web + DNS flow"
    else:
        title = "Service probing"
    top_ends = ", ".join(f"{e} ×{n:,}" for e, n in st["ends"].most_common(2))
    facts = [
        f"{st['sessions']:,} sessions in {st['span']/60:.1f} min",
        f"{len(st['ports']):,} ports · top {st['top_port']} " + (f"({st['top_share']:.0f}%)" if st["top_share"] >= 1 else "(<1%)"),
        f"{st['top_app']} · median gap {st['median']:.1f} s · CV {st['cv']:.2f}",
        f"ends: {top_ends}",
    ]
    sub_app = svc if kind == "auth" else st["top_app"]
    t0 = datetime.datetime.fromtimestamp(chunk[0][0]).strftime("%H:%M")
    t1 = datetime.datetime.fromtimestamp(chunk[-1][0]).strftime("%H:%M")
    return {
        "id": f"p{i}", "kind": kind, "title": title,
        "sub": f"{t0}–{t1} · {st['sessions']:,} sessions · {sub_app}",
        "ts": chunk[0][0], "te": chunk[-1][0],
        "metrics": [["sessions", f"{st['sessions']:,}"],
                    ["ports", f"{len(st['ports']):,}"],
                    ["bytes", fmt_bytes(st["bytes"])],
                    ["duration", f"{st['span']/60:.1f} min"],
                    ["top port", st["top_port"]],
                    ["top app", st["top_app"]]],
        "facts": facts,
        "ports_top": [p for p, _ in st["ports"].most_common(3)],
        "samples": _hunt_samples(chunk, 8),
    }


def _hunt_phases(rows, gap=240, limit=9):
    chunks, cur = [], []
    for e in rows:
        if cur and e[0] - cur[-1][0] > gap:
            chunks.append(cur)
            cur = []
        cur.append(e)
    if cur:
        chunks.append(cur)
    while len(chunks) > limit:
        gaps = [chunks[i + 1][0][0] - chunks[i][-1][0] for i in range(len(chunks) - 1)]
        i = min(range(len(gaps)), key=lambda j: gaps[j])
        chunks[i] = chunks[i] + chunks[i + 1]
        del chunks[i + 1]
    return chunks


def build_story(c, rows):
    rows = sorted(rows)
    t0, t1 = rows[0][0], rows[-1][0]
    f = c["features"]
    nodes = [{
        "id": "actor", "kind": "actor", "title": c["src"],
        "sub": f"{c['country'] or 'unknown'} · risk {c['risk']}",
        "ts": t0, "te": t1,
        "metrics": [["sessions", f"{c['sessions']:,}"],
                    ["ports", f"{f['uniq_ports']:,}"],
                    ["bytes", fmt_bytes(c["bytes"])],
                    ["span", f"{c['span_s']/60:.0f} min"],
                    ["automation", f"{c['automation_score']}/100"],
                    ["confidence", c["confidence"]]],
        "facts": c["evidence"],
        "samples": [],
    }, {
        "id": "contact", "kind": "contact", "title": "First contact",
        "sub": f"{rows[0][2]} · {rows[0][5] or 'unknown'}",
        "ts": t0, "te": t0,
        "metrics": [["time", datetime.datetime.fromtimestamp(t0).strftime("%H:%M:%S")],
                    ["dport", str(rows[0][2])],
                    ["app", rows[0][5] or ""],
                    ["bytes", fmt_bytes(rows[0][7])],
                    ["elapsed", f"{rows[0][8]} s"],
                    ["end", rows[0][9] or ""]],
        "facts": [f"First packet to {rows[0][2]}/{rows[0][5] or 'unknown'}",
                  f"{rows[0][7]:,} bytes, {rows[0][8]} s, end {rows[0][9] or 'unknown'}",
                  f"source port {rows[0][3]} · {rows[0][6]}"],
        "samples": _hunt_samples(rows[:5], 5),
    }]
    base = "outbound" if "outbound" in c["verdict"].lower() else ""
    merged = []
    for chunk in _hunt_phases(rows):
        kind = _hunt_kind(_hunt_stats(chunk), base)
        if merged and kind == merged[-1][0] and \
                chunk[0][0] - merged[-1][1][-1][0] <= 1800:
            merged[-1] = (kind, merged[-1][1] + chunk)
        else:
            merged.append((kind, chunk))
    for i, (kind, chunk) in enumerate(merged, 1):
        nodes.append(_hunt_phase_node(chunk, i, kind))
    last = rows[-1]
    nodes.append({
        "id": "stop", "kind": "stop", "title": "Traffic stops",
        "sub": last[9] or "no more sessions",
        "ts": t1, "te": t1,
        "metrics": [["last seen", datetime.datetime.fromtimestamp(t1).strftime("%H:%M:%S")],
                    ["end reason", last[9] or "unknown"],
                    ["total", f"{c['sessions']:,} sessions"],
                    ["volume", fmt_bytes(c["bytes"])]],
        "facts": [f"Last session at {datetime.datetime.fromtimestamp(t1)}",
                  f"End reason: {last[9] or 'unknown'}",
                  f"Active for {c['span_s']/60:.0f} minutes end to end"],
        "samples": _hunt_samples(rows[-5:], 5),
    })
    return {
        "ip": c["src"], "country": c["country"], "verdict": c["verdict"],
        "confidence": c["confidence"], "risk": c["risk"],
        "automation": c["automation_score"], "label": c["label"],
        "sessions": c["sessions"], "bytes": c["bytes"],
        "span_s": c["span_s"], "first": c["first"], "last": c["last"],
        "evidence": c["evidence"], "t0": t0, "t1": t1,
        "nodes": nodes,
    }


HUNT_CATS = [
    ("all", "all cases"), ("auth", "credential / exploit"),
    ("scan", "scanners & crawlers"), ("beacon", "beacons"),
    ("console", "console / human"), ("outbound", "outbound"),
    ("flood", "flood"), ("probe", "probe"),
]


def _hunt_cat(v):
    v = v.lower()
    if "crawler" in v or "scanner" in v:
        return "scan"
    if "beacon" in v:
        return "beacon"
    if "credential" in v or "exploit" in v:
        return "auth"
    if "console" in v or "interactive" in v:
        return "console"
    if "outbound" in v:
        return "outbound"
    if "flood" in v or "sip" in v:
        return "flood"
    return "probe"


def _triage_axes(c):
    """Six 0-100 axes for the per-source radar. Profile, not proof."""
    return charts.profile_axes(c)


def _triage_priority(c):
    return charts.priority_band(c)


def _triage_recommendation(c):
    return charts.recommendation(c)


def triage_panel(c, cp=None):
    """SOC-style per-IP assessment: likelihood, profile radar, recommendation."""
    f = c.get("features") or {}
    src = c.get("src") or ""
    country = c.get("country") or "unknown country"
    sessions = int(c.get("sessions") or 0)
    span = int(c.get("span_s") or 0)
    span_txt = (f"{span // 3600}h {(span % 3600) // 60:02d}m" if span >= 3600
                else f"{max(1, span // 60)}m")
    verdict = (c.get("verdict") or "unclassified").strip()
    priority, pcls = _triage_priority(c)
    verb, next_step = _triage_recommendation(c)
    p_attack = float(cp["p_attack"]) if cp and cp.get("p_attack") is not None else None
    likelihood = (f"{p_attack:.0%}" if p_attack is not None
                  else f"{float(c.get('risk') or 0):.0f}/100")
    like_label = "attack likelihood (ML)" if p_attack is not None else "rule risk"
    top_port = f.get("top_port") or ""
    app = f.get("app") or ""
    shape = f"{sessions:,} sessions over {span_txt}"
    if app:
        shape += f", mostly {esc(str(app))}"
    if top_port:
        shape += f" (top port {esc(str(top_port))})"
    reasons = list(c.get("evidence") or [])[:4]
    return (
        "<section class='triage'>"
        "<div class='triage-head'><div>"
        "<div class='triage-kicker'>ANALYST TRIAGE</div>"
        f"<h2>{esc(verdict)}</h2>"
        f"<div class='sub mono'>{esc(src)} · {esc(country)} · {shape}</div>"
        "</div><div class='triage-tags'>"
        f"<span class='sev {pcls}'>{priority} priority</span>"
        f"<span class='hbadge'>{esc(c.get('confidence') or 'unknown')} confidence</span>"
        f"<span class='hbadge'>risk {float(c.get('risk') or 0):.1f}</span>"
        "</div></div>"
        "<div class='triage-body'>"
        "<div class='radar-wrap'>"
        + charts.radar(_triage_axes(c), title=f"Behaviour profile for {src}")
        + "<div class='radar-cap'>behaviour profile · 0–100</div></div>"
        "<div class='triage-copy'>"
        "<div class='triage-metrics'>"
        f"<div><b>{likelihood}</b><span>{like_label}</span></div>"
        f"<div><b>{int(c.get('automation_score') or 0)}/100</b><span>automation</span></div>"
        f"<div><b>{f.get('uniq_ports', 0)}</b><span>ports touched</span></div>"
        f"<div><b>{esc(c.get('confidence') or '—')}</b><span>confidence</span></div>"
        "</div>"
        "<ul class='triage-signals'>"
        + "".join(f"<li>{esc(x)}</li>" for x in reasons)
        + "</ul>"
        "<div class='triage-rec'>"
        f"<div><span class='triage-label'>Recommendation</span><b>{verb}</b>"
        f"<p>{esc(next_step)}</p></div>"
        "<div class='triage-next'><span class='triage-label'>Next step</span>"
        f"<p><a href='#path'>Play the attack path</a> · "
        f"<a href='/events?src={esc(src)}'>review raw sessions</a></p></div>"
        "</div>"
        "<p class='meta'>Likelihood and profile are inferred from traffic metadata. "
        "They are not proof of compromise. The firewall is monitor-only, so no block "
        "action is configured.</p>"
        "</div></div></section>")


def page_hunt_index(B, ev=None, C=None, q=""):
    """Live case finder. The full ranked list lives in Sources, not here."""
    q = (q or "").strip()
    if not B or not B.get("cases"):
        return layout("Cases", "<h1>Find a source</h1>"
                      "<p class='meta'>No behaviour data.</p>", "investigate")
    all_cases = [c for c in B["cases"] if not c["verdict"].startswith("background")]
    all_cases.sort(key=lambda c: (-c["automation_score"], -c["risk"], -c["sessions"]))
    cats = collections.Counter(_hunt_cat(c["verdict"]) for c in all_cases)
    index = [{
        "s": c["src"],
        "v": c["verdict"],
        "l": c["label"],
        "c": c.get("country") or "",
        "k": _hunt_cat(c["verdict"]),
        "a": c.get("automation_score") or 0,
        "r": c.get("risk") or 0,
        "n": c.get("sessions") or 0,
    } for c in all_cases]

    def row(c):
        cat = _hunt_cat(c["verdict"])
        return (f"<a class='caserow' href='/investigate/{esc(c['src'])}' data-cat='{cat}'>"
                f"<span class='cr-ip mono'>{esc(c['src'])}</span>"
                f"<span class='cr-verdict'>{esc(c['verdict'])}</span>"
                f"<span class='cr-country'>{esc(c['country'] or 'unknown')}</span>"
                f"<span class='cr-open'>open →</span></a>")

    needle = q.lower()
    matches = ([c for c in all_cases
                if needle in " ".join([c["src"], c.get("country") or "",
                                       c["verdict"], c["label"]]).lower()]
               if q else [])

    b = ["<div class='hunt-kicker'>CASE SEARCH</div>",
         "<h1>Find a source</h1>",
         "<div class='sub'>Enter an IP address, a country or a behaviour verdict. "
         "A match opens one page with the summary, attack path, evidence and raw sessions.</div>",
         "<form class='herosearch' id='caseform' action='/investigate' method='get' "
         "role='search'>"
         f"<input id='caseq' type='search' name='q' value='{esc(q)}' autofocus "
         "autocomplete='off' spellcheck='false' "
         "placeholder='e.g. 162.250.126.218, Indonesia, RDP, beacon' "
         "aria-label='Search cases by IP, country or verdict' "
         "aria-controls='casegrid' aria-autocomplete='list'>"
         "<button type='submit'>Search cases</button></form>"]

    b.append("<div class='casehints' id='casehints'" + (" hidden" if q else "") + ">"
             "<div><b>By address</b><span>Paste an IP to jump straight to its case.</span></div>"
             "<div><b>By place</b><span>Try a country name such as Indonesia.</span></div>"
             "<div><b>By behaviour</b><span>Try RDP, SMB, beacon, scanner or console.</span></div>"
             "</div>")

    if q:
        b.append(f"<p class='meta' id='casematch'>{len(matches):,} match"
                 f"{'' if len(matches) == 1 else 'es'} for “{esc(q)}” · "
                 "<a href='/investigate'>clear search</a></p>")
    else:
        b.append("<p class='meta' id='casematch' hidden></p>")

    b.append("<div class='hunt-cats' id='casecats'" + (" hidden" if not q else "") + ">")
    for key, label in HUNT_CATS:
        n = (len(matches) if key == "all" else
             sum(1 for c in matches if _hunt_cat(c["verdict"]) == key))
        b.append(f"<button class='catbtn{' on' if key == 'all' else ''}' "
                 f"data-cat='{key}'>{esc(label)} <span>{n}</span></button>")
    b.append("</div><span class='meta' id='casecount'></span>")
    b.append("<div class='caserows' id='casegrid'" + ("" if q else " hidden") + ">")
    if q:
        for c in matches:
            b.append(row(c))
        if not matches:
            b.append("<p class='meta'>No case matches that search. Try an IP address, "
                     "a country, or <a href='/sources'>browse all sources</a>.</p>")
    b.append("</div>")

    b.append("<p class='meta' id='casebrowse'" + ("" if not q else " hidden") +
             ">Prefer a ranked list? <a href='/sources'>Browse all "
             f"{len(all_cases):,} flagged sources</a>, or start from "
             "<a href='/'>the top priorities</a>.</p>")

    payload = json.dumps(index, separators=(",", ":")).replace("<", "\\u003c")
    b.append(f"<script>window.__CASE_INDEX__={payload};</script>")
    b.append(CASE_SEARCH_JS)
    return layout("Cases", "".join(b), "investigate")


CASE_SEARCH_JS = r"""
<script>
(function(){
  var index = window.__CASE_INDEX__ || [];
  var form = document.getElementById('caseform');
  var input = document.getElementById('caseq');
  var grid = document.getElementById('casegrid');
  var hints = document.getElementById('casehints');
  var cats = document.getElementById('casecats');
  var match = document.getElementById('casematch');
  var count = document.getElementById('casecount');
  var browse = document.getElementById('casebrowse');
  if(!input || !grid || !index.length) return;
  var cat = 'all';
  var labels = {};
  [].slice.call(cats.querySelectorAll('.catbtn')).forEach(function(b){
    labels[b.dataset.cat] = b;
  });

  function el(tag, cls, text){
    var n = document.createElement(tag);
    if(cls) n.className = cls;
    if(text != null) n.textContent = text;
    return n;
  }
  function catCount(rows, key){
    if(key === 'all') return rows.length;
    return rows.filter(function(r){ return r.k === key; }).length;
  }
  function paint(rows){
    grid.textContent = '';
    rows.forEach(function(r){
      var a = el('a','caserow');
      a.href = '/investigate/' + encodeURIComponent(r.s);
      a.dataset.cat = r.k;
      a.appendChild(el('span','cr-ip mono',r.s));
      a.appendChild(el('span','cr-verdict',r.v));
      a.appendChild(el('span','cr-country',r.c || 'unknown'));
      a.appendChild(el('span','cr-open','open →'));
      grid.appendChild(a);
    });
    if(!rows.length){
      var p = el('p','meta','No case matches that search. Try an IP address, or ');
      var a = el('a',null,'browse all sources'); a.href = '/sources';
      p.appendChild(a); p.appendChild(document.createTextNode('.'));
      grid.appendChild(p);
    }
  }
  function apply(showAll){
    var q = input.value.trim().toLowerCase();
    var has = !!q;
    hints.hidden = has;
    browse.hidden = has;
    cats.hidden = !has;
    grid.hidden = !has;
    match.hidden = !has;
    if(!has && !showAll){
      grid.textContent = '';
      if(count) count.textContent = '';
      return;
    }
    var rows = index.filter(function(r){
      if(cat !== 'all' && r.k !== cat) return false;
      if(!q) return true;
      return (r.s + ' ' + r.c + ' ' + r.v + ' ' + r.l).toLowerCase().indexOf(q) >= 0;
    });
    paint(rows);
    if(count) count.textContent = rows.length + ' of ' + index.length + ' cases';
    var total = index.filter(function(r){
      if(!q) return true;
      return (r.s + ' ' + r.c + ' ' + r.v + ' ' + r.l).toLowerCase().indexOf(q) >= 0;
    });
    Object.keys(labels).forEach(function(k){
      var span = labels[k].querySelector('span');
      if(span) span.textContent = catCount(total, k);
    });
    if(match){
      match.textContent = total.length.toLocaleString() + ' match' +
        (total.length === 1 ? '' : 'es') + ' for “' + input.value.trim() + '”';
      var clear = el('a',null,'clear search'); clear.href = '#';
      clear.addEventListener('click', function(e){
        e.preventDefault(); input.value=''; cat='all';
        Object.keys(labels).forEach(function(k){ labels[k].classList.toggle('on', k==='all'); });
        apply(false); input.focus();
      });
      match.appendChild(document.createTextNode(' · '));
      match.appendChild(clear);
    }
    if(history.replaceState){
      var url='/investigate' + (q ? '?q=' + encodeURIComponent(input.value.trim()) : '');
      history.replaceState(null, '', url);
    }
  }
  input.addEventListener('input', function(){ apply(false); });
  input.addEventListener('focus', function(){ if(input.value.trim()) apply(false); });
  input.addEventListener('keydown', function(e){
    if(e.key === 'Enter'){
      var first = grid.querySelector('.caserow');
      if(first && input.value.trim()){ e.preventDefault(); first.click(); return; }
      if(input.value.trim()) return;
      e.preventDefault();
    }
    if(e.key === 'ArrowDown'){
      var first = grid.querySelector('.caserow');
      if(first){ e.preventDefault(); first.focus(); }
    }
    if(e.key === 'Escape'){ input.value=''; cat='all'; apply(false); }
  });
  grid.addEventListener('keydown', function(e){
    if(e.key === 'ArrowDown' || e.key === 'ArrowUp'){
      var rows = [].slice.call(grid.querySelectorAll('.caserow'));
      var i = rows.indexOf(document.activeElement);
      if(i < 0) return;
      e.preventDefault();
      var n = rows[i + (e.key === 'ArrowDown' ? 1 : -1)];
      if(n) n.focus(); else input.focus();
    }
  });
  Object.keys(labels).forEach(function(k){
    labels[k].addEventListener('click', function(){
      cat = k;
      Object.keys(labels).forEach(function(x){ labels[x].classList.toggle('on', x===k); });
      apply(true);
    });
  });
  if(input.value.trim()) apply(false);
})();
</script>
"""


def page_investigate(R, B, ev, ip, C=None, qs=None):
    if not B:
        return layout("Investigate", "<h1>Investigation</h1>"
                      "<p class='meta'>No behaviour data.</p>", "investigate")
    c = next((x for x in B["cases"] if x["src"] == ip), None)
    rows = ev.get(ip) or []
    if not c or not rows:
        d = next((x for x in R["dossiers"] if x["src"] == ip), None) if R else None
        if not d and not rows:
            return layout("Not found", f"<h1 class='mono'>{esc(ip)}</h1>"
                          "<p class='meta'>No traffic was recorded from this source. "
                          "<a href='/investigate'>Search another IP</a></p>", "investigate")
        b = [f"<div class='hunt-head'><div><h1 class='mono'>{esc(ip)}</h1>"
             "<div class='hunt-badges'>"
             + (f"<span class='hbadge'>{esc(d['country'])}</span>"
                f"<span class='hbadge'>{esc(d['label'])}</span>" if d else "")
             + "</div></div><div class='hunt-actions'>"
             f"<a class='btn ghost' href='/investigate'>← all cases</a></div></div>",
             "<div class='note'>This source has traffic but no behavioural case or "
             "attack path. The evidence below is the full record.</div>"]
        if d:
            b.append("<div id='details'>" + source_detail(R, ev, ip, qs or {}, C, B,
                                                          embed=True) + "</div>")
        else:
            b.append("<p class='meta'>No raw sessions remain for this source.</p>")
        return layout(f"{ip}", "".join(b), "investigate")
    story = build_story(c, rows)
    cp = next((x for x in C["predictions"] if x["src"] == ip), None) if C else None
    if cp:
        story["nodes"][0]["facts"] = story["nodes"][0]["facts"] + [
            f"ML class: {cp['predicted']} (p attack {cp['p_attack']:.1%}, "
            f"confidence {cp['confidence']})"]
    steps = "".join(
        f"<li><b>{esc(n['title'])}</b><span>"
        f"{datetime.datetime.fromtimestamp(n['ts']).strftime('%H:%M:%S')}, "
        f"{esc(n['sub'])}</span></li>" for n in story["nodes"][1:])
    b = [f"<div class='hunt-head'><div>"
         f"<h1 class='mono'>{esc(ip)}</h1>"
         f"<div class='hunt-badges'>"
         f"<span class='hbadge'>{esc(c['country'] or 'unknown')}</span>"
         f"<span class='hbadge hi'>{esc(c['verdict'])}</span>"
         f"<span class='hbadge'>confidence {esc(c['confidence'])}</span>"
         f"<span class='hbadge'>label <code>{esc(c['label'])}</code></span>"
         + (f"<span class='hbadge'>ML {esc(cp['predicted'])} · {cp['p_attack']:.0%}</span>"
            if cp else "")
         + f"</div></div><div class='hunt-actions'>"
         + (f"<a class='btn' href='/classification?q={esc(ip)}'>classifier</a>"
            if cp else "")
         + f"<a class='btn' href='/events?src={esc(ip)}'>raw events</a>"
         f"<button class='btn ghost' type='button' id='copyip' "
         f"data-ip='{esc(ip)}'>copy IP</button>"
         f"<a class='btn ghost' href='/investigate'>← all cases</a></div></div>"]
    b.append("<div id='summary'>" + triage_panel(c, cp) + "</div>")
    b.append(f"<ol class='steplist' aria-label='What happened, in order'>{steps}</ol>")
    b.append("<div id='path'></div>")
    b.append("<div class='hunt-shell'><div class='hunt-main'>")
    b.append("<div class='hunt-stage' id='stage'>"
             "<svg id='graph' role='img' aria-label='attack path graph'>"
             "<defs>"
             "<pattern id='gridp' width='44' height='44' patternUnits='userSpaceOnUse'>"
             "<path d='M44 0H0V44' fill='none' stroke='#1e2532' stroke-width='1'/>"
             "</pattern>"
             "<filter id='glow' x='-60%' y='-60%' width='220%' height='220%'>"
             "<feGaussianBlur stdDeviation='5' result='b'/>"
             "<feMerge><feMergeNode in='b'/><feMergeNode in='SourceGraphic'/></feMerge>"
             "</filter>"
             "<linearGradient id='scan' x1='0' x2='1'>"
             "<stop offset='0' stop-color='#58a6ff' stop-opacity='0'/>"
             "<stop offset='.5' stop-color='#58a6ff' stop-opacity='.7'/>"
             "<stop offset='1' stop-color='#58a6ff' stop-opacity='0'/>"
             "</linearGradient></defs>"
             "<rect width='100%' height='100%' fill='url(#gridp)'/>"
             "<g id='viewport'>"
             "<line id='spine' x1='0' y1='0' x2='0' y2='0'/>"
             "<line id='scanline' x1='40' y1='0' x2='860' y2='0' stroke='url(#scan)' "
             "stroke-width='2' opacity='0'/>"
             "<g id='edges'></g><g id='nodes'></g>"
             "</g></svg>"
             "<div class='hunt-mini' id='mini'></div>"
             "<div class='hunt-tools'>"
             "<button id='zin' title='zoom in'>+</button>"
             "<button id='zout' title='zoom out'>−</button>"
             "<button id='fit' title='fit all'>fit</button>"
             "<button id='top' title='back to start'>top</button></div>"
             "<div class='hunt-hud'><span id='hunt-clock'>--:--:--</span>"
             "<span id='hunt-state'>scroll / drag to move</span></div>"
             "</div>")
    b.append("<div class='hunt-scrub'>"
             "<button id='playbtn'>▶ replay</button>"
             "<input id='scrub' type='range' min='0' max='1000' value='1000'>"
             "<span id='scrub-label' class='mono'>full window</span></div>")
    b.append("<div class='hunt-legend out'>"
             "<span><i style='background:#58a6ff'></i>actor / contact</span>"
             "<span><i style='background:#d29922'></i>sweep / probe</span>"
             "<span><i style='background:#f85149'></i>credentials</span>"
             "<span><i style='background:#39c5cf'></i>beacon</span>"
             "<span><i style='background:#bc8cff'></i>console</span>"
             "<span><i style='background:#ff7b72'></i>outbound</span>"
             "<span><i style='background:#f0883e'></i>flood</span>"
             "<span><i style='background:#8b949e'></i>stop</span></div>")
    b.append("</div>")
    b.append("<aside class='drawer' id='drawer'>"
             "<div class='drawer-kicker'>SELECT A NODE</div>"
             "<h2>Read the path</h2>"
             "<p class='meta'>Each circle is the first packet, an activity phase, "
             "or the point where traffic stopped. Click a node to see the sessions "
             "behind it. Use replay to walk the path in time.</p>"
             "<ul class='facts'>"
             + "".join(f"<li>{esc(x)}</li>" for x in c["evidence"]) +
             "</ul></aside></div>")
    data = json.dumps(story, separators=(",", ":"), default=str).replace("<", "\\u003c")
    b.append(f"<script id='story-data' type='application/json'>{data}</script>")
    b.append("<script>" + HUNT_JS + "</script>")
    f = c.get("features") or {}
    prints = [("distinct destination ports", f.get("uniq_ports", "—")),
              ("top port and its share", f"{f.get('top_port', '—')} ({f.get('top_share', '—')}%)"),
              ("port step sequentiality", f.get("sequential", "—")),
              ("median and mean gap", f"{f.get('iat_median', '—')} s / {f.get('iat_mean', '—')} s"),
              ("inter-arrival variation (CV)", f.get("iat_cv", "—")),
              ("mean session size", f"{float(f.get('bytes_mean') or 0)/1e6:.2f} MB"),
              ("sessions with no bytes", f"{f.get('zero_pct', '—')}%"),
              ("mean and longest session", f"{f.get('dur_mean', '—')} s / {f.get('dur_max', '—')} s"),
              ("protocol", f.get("proto", "—")),
              ("end reasons", ", ".join(f"{e} ({n:,})" for e, n in (f.get("ends") or [])) or "—")]
    b.append("<section id='fingerprint'><h2>Fingerprint</h2><div class='card facts-grid'>"
             + "".join(f"<div><span>{esc(k)}</span><b>{esc(str(v))}</b></div>" for k, v in prints)
             + "</div></section>")
    if R:
        b.append("<section id='details'><h2>Evidence &amp; sessions</h2>"
                 + source_detail(R, ev, ip, qs or {}, C, B, embed=True) + "</section>")
    order = [x for x in B["cases"] if not x["verdict"].startswith("background")]
    order.sort(key=lambda x: (-x["automation_score"], -x["risk"], -x["sessions"]))
    pos = next((i for i, x in enumerate(order) if x["src"] == ip), None)
    if pos is not None and len(order) > 1:
        prev = order[pos - 1] if pos > 0 else order[-1]
        nxt = order[(pos + 1) % len(order)]
        b.append("<nav class='casenext' aria-label='Adjacent cases'>"
                 f"<a class='prev' href='/investigate/{esc(prev['src'])}'>"
                 f"<span>← previous</span><b class='mono'>{esc(prev['src'])}</b>"
                 f"<small>{esc(prev['verdict'])}</small></a>"
                 f"<a class='next' href='/investigate/{esc(nxt['src'])}'>"
                 f"<span>next →</span><b class='mono'>{esc(nxt['src'])}</b>"
                 f"<small>{esc(nxt['verdict'])}</small></a></nav>")
    b.append(CASE_JS)
    return layout(f"Investigate {ip}", "".join(b), "investigate")

HUNT_JS = r"""
(function(){
  var story = JSON.parse(document.getElementById('story-data').textContent);
  if(!story || !story.nodes || !story.nodes.length) return;
  var NS='http://www.w3.org/2000/svg';
  var svg=document.getElementById('graph');
  var viewport=document.getElementById('viewport');
  var edgesG=document.getElementById('edges');
  var nodesG=document.getElementById('nodes');
  var spine=document.getElementById('spine');
  var scanline=document.getElementById('scanline');
  var drawer=document.getElementById('drawer');
  var clock=document.getElementById('hunt-clock');
  var state=document.getElementById('hunt-state');
  var slider=document.getElementById('scrub');
  var label=document.getElementById('scrub-label');
  var playbtn=document.getElementById('playbtn');
  var KIND={actor:'#58a6ff',contact:'#58a6ff',scan:'#d29922',auth:'#f85149',
            console:'#bc8cff',beacon:'#39c5cf',outbound:'#ff7b72',
            flood:'#f0883e',probe:'#58a6ff',stop:'#8b949e'};
  var ICON={
    actor:'M0 -9V9M-9 0H9M0 0m-4 0a4 4 0 1 0 8 0a4 4 0 1 0-8 0',
    contact:'M-2 -11L7 -2H2L5 11L-6 0H-1Z',
    scan:'M-13 0A13 13 0 0 1 13 0M-8 0A8 8 0 0 1 8 0M-3 0A3 3 0 0 1 3 0M0 0L9 -7',
    auth:'M-8 -4a4 4 0 1 0 8 0a4 4 0 1 0-8 0M0 0L11 11M8 8L11 5M10 10L13 7',
    console:'M-11 -8H11V8H-11ZM-7 -3L-3 1L-7 5M0 5H7',
    beacon:'M-2 9H2M0 9V5M-7 2A9 9 0 0 1 7 2M-12 7A16 16 0 0 1 12 7',
    outbound:'M-9 9L9 -9M0 -9H9V0',
    flood:'M-11 9Q-5 -9 0 0T11 9M-11 3Q-5 -15 0 -6T11 3',
    probe:'M-9 9L9 -9M-9 -9H9V9',
    stop:'M-7 -7H7V7H-7ZM-4 0H4'
  };
  var W=900, STEP=132;
  var H=Math.max(720, 190+(story.nodes.length-1)*STEP);
  var pos={};
  story.nodes.forEach(function(n,i){
    if(i===0) pos[n.id]={x:W/2,y:78};
    else { var k=i-1; pos[n.id]={x:(k%2? W/2+150:W/2-150), y:170+k*STEP}; }
  });
  var lastNode=story.nodes[story.nodes.length-1];
  var off=Math.max(0,(H-(pos[lastNode.id].y-78)-140)/2);
  if(off>0){ story.nodes.forEach(function(n){ pos[n.id].y+=off; }); }
  function el(tag,attrs,parent){
    var e=document.createElementNS(NS,tag);
    for(var k in attrs) e.setAttribute(k,attrs[k]);
    if(parent) parent.appendChild(e);
    return e;
  }
  function cut(s,n){ s=String(s||''); return s.length>n?s.slice(0,n-1)+'…':s; }
  function esc(s){ return String(s==null?'':s).replace(/[&<>"']/g,function(c){
    return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c];}); }
  function fmtClock(ts){
    var d=new Date(ts*1000);
    function p(n){ return (n<10?'0':'')+n; }
    return p(d.getHours())+':'+p(d.getMinutes())+':'+p(d.getSeconds());
  }
  function fmtGap(s){
    if(!s||s<1) return '';
    if(s<90) return '+' + Math.round(s) + 's';
    if(s<5400) return '+' + Math.round(s/60) + 'm';
    return '+' + (s/3600).toFixed(1) + 'h';
  }
  function clamp(v,a,b){ return Math.max(a,Math.min(b,v)); }

  // spine
  var last=pos[story.nodes[story.nodes.length-1].id];
  spine.setAttribute('x1',W/2); spine.setAttribute('x2',W/2);
  spine.setAttribute('y1',78); spine.setAttribute('y2',last.y+40);

  var edgeEls=[];
  story.nodes.forEach(function(n,i){
    if(i===0) return;
    var p=story.nodes[i-1];
    var a=pos[p.id], b=pos[n.id];
    var ra=p.kind==='actor'?40:28, rb=n.kind==='actor'?40:28;
    var d='M'+a.x+','+(a.y+ra)+' C'+a.x+','+(a.y+74)+' '+b.x+','+(b.y-74)+' '+b.x+','+(b.y-rb);
    var col=KIND[n.kind]||'#58a6ff';
    var path=el('path',{d:d,fill:'none',stroke:col,'stroke-width':2,
      'stroke-opacity':'0.55','stroke-dasharray':'7 7',class:'edge'},edgesG);
    var gap=fmtGap(n.ts - p.te);
    if(gap){
      var tx=el('text',{x:W/2,y:(a.y+b.y)/2+4,class:'elabel','text-anchor':'middle'},edgesG);
      tx.textContent=gap;
    }
    var spark=el('circle',{r:2.6,fill:col,opacity:'0.9'},edgesG);
    el('animateMotion',{dur:'3.4s',repeatCount:'indefinite',path:d},spark);
    edgeEls.push({el:path,ts:n.ts});
  });

  function iconPath(kind){
    var p=el('path',{d:ICON[kind]||ICON.probe,fill:'none',stroke:'currentColor',
      'stroke-width':2,'stroke-linecap':'round','stroke-linejoin':'round',
      transform:'scale(.82)',class:'icon'},null);
    return p;
  }

  story.nodes.forEach(function(n,i){
    var p=pos[n.id], col=KIND[n.kind]||'#58a6ff';
    var r=n.kind==='actor'?40:28;
    var g=el('g',{class:'node kind-'+n.kind+(i===0?' actor':''),
      transform:'translate('+p.x+','+p.y+')',style:'--c:'+col},nodesG);
    g.dataset.id=n.id; g.dataset.ts=n.ts;
    el('circle',{r:r+13,fill:col,opacity:'0.10',class:'halo',filter:'url(#glow)'},g);
    el('circle',{r:r,fill:'#11151d',stroke:col,'stroke-width':2.5,class:'ring'},g);
    el('circle',{r:r-7,fill:col,opacity:'0.16',class:'core'},g);
    var ip=iconPath(n.kind); g.appendChild(ip);
    var t=el('text',{y:-(r+12),class:'ntime','text-anchor':'middle'},g);
    t.textContent=fmtClock(n.ts);
    if(n.kind==='actor'){
      var a1=el('text',{y:r+24,class:'ntitle big','text-anchor':'middle'},g);
      a1.textContent=n.title;
      var a2=el('text',{y:r+42,class:'nsub','text-anchor':'middle'},g);
      a2.textContent=cut(n.sub,44);
    } else {
      var left=p.x<W/2;
      var lx=left?-(r+16):(r+16);
      var a=left?'end':'start';
      var t1=el('text',{x:lx,y:-2,class:'ntitle','text-anchor':a},g);
      t1.textContent=cut(n.title,30);
      var t2=el('text',{x:lx,y:14,class:'nsub','text-anchor':a},g);
      t2.textContent=cut(n.sub,36);
      if(n.ports_top && n.ports_top.length){
        var t3=el('text',{x:lx,y:29,class:'nmeta','text-anchor':a},g);
        t3.textContent=cut('ports '+n.ports_top.join(' · '),34);
      }
    }
    g.addEventListener('click',function(e){
      e.stopPropagation();
      if(dragMoved) return;
      pick(n);
    });
  });

  var mini=document.getElementById('mini');
  var miniFill=document.createElement('i'); miniFill.id='minifill'; mini.appendChild(miniFill);
  var topY=pos[story.nodes[0].id].y, botY=pos[lastNode.id].y;
  story.nodes.forEach(function(n){
    var b=document.createElement('button');
    b.className='mini-dot';
    b.style.top=(((pos[n.id].y-topY)/Math.max(1,botY-topY))*100)+'%';
    b.style.background=KIND[n.kind]||'#58a6ff';
    b.title=n.title;
    b.onclick=function(e){e.stopPropagation(); pick(n); focus(n);};
    mini.appendChild(b);
  });
  function setMini(y){
    miniFill.style.height=(((y-topY)/Math.max(1,botY-topY))*100)+'%';
  }

  var selected=null;
  function select(n){
    selected=n;
    Array.prototype.forEach.call(nodesG.querySelectorAll('.node'),function(g){
      g.classList.toggle('sel',g.dataset.id===n.id);
    });
    state.textContent=n.title;
  }

  function show(n){
    var html='';
    html+='<div class="drawer-kicker">'+esc(n.kind)+' node</div>';
    html+='<h2>'+esc(n.title)+'</h2>';
    html+='<div class="drawer-sub">'+esc(n.sub||'')+'</div>';
    html+='<div class="drawer-time">'+fmtClock(n.ts)+(n.te>n.ts?' → '+fmtClock(n.te):'')+'</div>';
    html+='<div class="metrics">';
    (n.metrics||[]).forEach(function(m){
      html+='<div class="metric"><span>'+esc(m[0])+'</span><b>'+esc(m[1])+'</b></div>';
    });
    html+='</div>';
    if(n.facts && n.facts.length){
      html+='<div class="drawer-sec">evidence</div><ul class="facts">';
      n.facts.forEach(function(f){html+='<li>'+esc(f)+'</li>';});
      html+='</ul>';
    }
    if(n.samples && n.samples.length){
      html+='<div class="drawer-sec">sample sessions</div>';
      html+='<table class="samples"><tr><th>time</th><th>port</th><th>app</th><th>bytes</th><th>end</th></tr>';
      n.samples.forEach(function(s){
        html+='<tr><td>'+esc(s.t)+'</td><td>'+esc(s.dport)+'</td><td>'+esc(s.app)+'</td><td>'+esc(s.bytes)+'</td><td>'+esc(s.end)+'</td></tr>';
      });
      html+='</table>';
    }
    html+='<div class="drawer-links"><a href="/events?src='+encodeURIComponent(story.ip)+'">all raw sessions</a></div>';
    drawer.innerHTML=html;
  }

  function pick(n){
    if(n.kind!=='actor'){ stopPlay(); setTime(n.te||n.ts); }
    select(n); show(n);
  }

  // viewBox pan/zoom
  var vb={x:0,y:0,w:W,h:720};
  function apply(){
    svg.setAttribute('viewBox',vb.x+' '+vb.y+' '+vb.w+' '+vb.h);
  }
  function focus(n){
    var p=pos[n.id];
    var target=clamp(p.y-vb.h*0.45,0,Math.max(0,H-vb.h));
    vb.y=target;
    apply();
  }
  function follow(y){
    var target=clamp(y-vb.h*0.45,0,Math.max(0,H-vb.h));
    vb.y += (target-vb.y)*0.3;
    apply();
  }
  function zoom(f,cx,cy){
    var nw=clamp(vb.w*f,300,W*1.7);
    var nh=vb.h*(nw/vb.w);
    var mx=(cx==null)?vb.x+vb.w/2:vb.x+cx*vb.w;
    var my=(cy==null)?vb.y+vb.h/2:vb.y+cy*vb.h;
    vb.x=mx-(mx-vb.x)*(nw/vb.w);
    vb.y=my-(my-vb.y)*(nh/vb.h);
    vb.w=nw; vb.h=nh;
    apply();
  }
  svg.addEventListener('wheel',function(e){
    e.preventDefault();
    var r=svg.getBoundingClientRect();
    zoom(e.deltaY>0?1.12:0.89,(e.clientX-r.left)/r.width,(e.clientY-r.top)/r.height);
  },{passive:false});
  var drag=null, dragMoved=false;
  svg.addEventListener('pointerdown',function(e){
    if(e.target.closest('.node')) return;
    drag={sx:e.clientX,sy:e.clientY,x:vb.x,y:vb.y};
    dragMoved=false; svg.setPointerCapture(e.pointerId);
  });
  svg.addEventListener('pointermove',function(e){
    if(!drag) return;
    var r=svg.getBoundingClientRect();
    var dx=(e.clientX-drag.sx)*vb.w/r.width;
    var dy=(e.clientY-drag.sy)*vb.h/r.height;
    if(Math.abs(e.clientX-drag.sx)+Math.abs(e.clientY-drag.sy)>4) dragMoved=true;
    vb.x=drag.x-dx; vb.y=drag.y-dy; apply();
  });
  svg.addEventListener('pointerup',function(){drag=null;setTimeout(function(){dragMoved=false;},60);});
  document.getElementById('zin').onclick=function(){zoom(0.82);};
  document.getElementById('zout').onclick=function(){zoom(1.22);};
  document.getElementById('fit').onclick=function(){vb={x:0,y:0,w:W,h:H};apply();};
  document.getElementById('top').onclick=function(){vb={x:0,y:0,w:W,h:720};apply();};

  // time
  function yForTime(t){
    var prev=story.nodes[0], next=null;
    for(var i=0;i<story.nodes.length;i++){
      if(story.nodes[i].ts<=t+0.5) prev=story.nodes[i];
      else { next=story.nodes[i]; break; }
    }
    if(!next) return pos[prev.id].y;
    var a=pos[prev.id].y, b=pos[next.id].y;
    var f=clamp((t-prev.ts)/Math.max(1,next.ts-prev.ts),0,1);
    return a+(b-a)*f;
  }
  function setTime(t){
    var span=Math.max(1,story.t1-story.t0);
    var v=clamp((t-story.t0)/span*1000,0,1000);
    slider.value=v;
    clock.textContent=fmtClock(t);
    label.textContent=(v>=999.5)?'full window':fmtClock(t);
    var y=yForTime(t);
    scanline.setAttribute('y1',y); scanline.setAttribute('y2',y);
    scanline.setAttribute('opacity','0.9');
    setMini(y);
    Array.prototype.forEach.call(nodesG.querySelectorAll('.node'),function(g){
      g.classList.toggle('future',(+g.dataset.ts)>t+0.5);
    });
    edgeEls.forEach(function(e){ e.el.classList.toggle('future',e.ts>t+0.5); });
    return y;
  }
  var timer=null;
  function stopPlay(){ if(timer){clearInterval(timer);timer=null;} playbtn.textContent='▶ replay'; }
  function play(){
    if(timer){stopPlay();return;}
    setTime(story.t0);
    var v=0; playbtn.textContent='⏸ pause';
    timer=setInterval(function(){
      v+=2;
      if(v>=1000){v=1000;setTime(story.t1);stopPlay();return;}
      var yy=setTime(story.t0+(story.t1-story.t0)*v/1000);
      follow(yy);
    },80);
  }
  playbtn.onclick=play;
  slider.addEventListener('input',function(){
    stopPlay();
    follow(setTime(story.t0+(story.t1-story.t0)*(+slider.value)/1000));
  });
  document.addEventListener('keydown',function(e){
    if(e.code==='Space' && !/INPUT|TEXTAREA/.test(document.activeElement.tagName)){
      e.preventDefault(); play();
    }
  });

  apply();
  var first=story.nodes[0];
  select(first); show(first);
  setTime(story.t1);
  state.textContent='drag · click · replay';
})();
"""


BEHAVIOR_JS = """
(function(){
 const D = window.__BEH_DATA__ || [];
 const INFO = window.__SRC_INFO__ || {};
 const $ = (id) => document.getElementById(id);
 const q = $('bq'), lab = $('blab'), verdict = $('bverdict'), auto = $('bauto');
 const conf = $('bconf'), sort = $('bsort'), tbody = $('brows');
 let page = 1;
 const PER = 50;

 function esc(v){ return String(v == null ? '' : v).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
 function fmt(n){ return Number(n || 0).toLocaleString(); }
 function band(r){ return r >= 30 ? 'hi' : (r >= 18 ? 'md' : 'lo'); }
 function tone(label){ return ({credential_attack:'red',flood:'red',outbound_anomaly:'red',port_scan:'org',enumeration:'org',beacon:'org'})[label] || ''; }
 function info(label){ return INFO[label] || [String(label||'').replace(/_/g,' '), '']; }
 function autoColor(s){ return s >= 70 ? '#f85149' : (s >= 40 ? '#d29922' : '#3fb950'); }
 function confCls(c){ return c === 'high' ? 'conf-high' : (c === 'medium' ? 'conf-medium' : 'conf-low'); }

 function match(d){
   if (lab.value && d.label !== lab.value) return false;
   if (verdict.value && d.verdict !== verdict.value) return false;
   if (conf.value && d.conf !== conf.value) return false;
   if (d.auto < (parseFloat(auto.value) || 0)) return false;
   const s = q.value.trim().toLowerCase();
   if (!s) return true;
   const hay = [d.src, d.country, d.verdict, d.label, info(d.label)[0], (d.flags||[]).join(' ')]
     .join(' ').toLowerCase();
   return hay.indexOf(s) >= 0;
 }

 function sorted(rows){
   const key = sort.value;
   return rows.sort(function(a, b){
     if (key === 'auto') return b.auto - a.auto || b.risk - a.risk;
     if (key === 'sessions') return b.sessions - a.sessions || b.risk - a.risk;
     if (key === 'recent') return String(b.last||'').localeCompare(String(a.last||''));
     return b.risk - a.risk || b.auto - a.auto;
   });
 }

 function render(){
   const rows = sorted(D.filter(match));
   const pages = Math.max(1, Math.ceil(rows.length / PER));
   if (page > pages) page = pages;
   const start = (page - 1) * PER;
   const chunk = rows.slice(start, start + PER);
   tbody.innerHTML = chunk.length ? chunk.map(function(d){
     const ci = info(d.label);
     const src = encodeURIComponent(d.src);
     const pct = Math.max(0, Math.min(100, d.auto));
     return '<tr>' +
       '<td><span class="badge ' + band(d.risk) + '">' + Number(d.risk).toFixed(1) + '</span></td>' +
       '<td><a class="mono" href="/investigate/' + src + '">' + esc(d.src) + '</a></td>' +
       '<td>' + esc(d.country || '—') + '</td>' +
       '<td style="min-width:220px">' + esc(d.verdict) + '</td>' +
       '<td><span class="tag ' + tone(d.label) + '" title="' + esc(ci[1]) + '">' + esc(ci[0]) + '</span></td>' +
       '<td class="num">' + fmt(d.sessions) + '</td>' +
       '<td><div class="autocell"><div class="meter"><i style="width:' + pct + '%;background:' + autoColor(pct) + '"></i></div><b>' + pct + '</b></div></td>' +
       '<td><span class="badge ' + confCls(d.conf) + '" title="Confidence of the verdict">' + esc(d.conf || '—') + '</span></td>' +
       '<td class="mono" style="white-space:nowrap">' + esc(d.first) + '–' + esc(d.last) +
         '<div class="meta">' + esc(d.span) + '</div></td>' +
       '<td class="rowacts"><a href="/investigate/' + src + '">graph</a>' +
         '<a href="/events?src=' + src + '">sessions</a></td>' +
       '</tr>';
   }).join('') : '<tr><td colspan="10" class="emptyrow">No cases match these filters.</td></tr>';

   $('bshown').textContent = fmt(rows.length);
   $('bfrom').textContent = rows.length ? fmt(start + 1) : '0';
   $('bto').textContent = fmt(Math.min(start + PER, rows.length));
   $('bpage').textContent = 'Page ' + page + ' of ' + pages;
   $('bprev').disabled = page <= 1;
   $('bnext').disabled = page >= pages;
   document.querySelectorAll('#bchips .classchip').forEach(function(b){
     b.classList.toggle('on', (b.getAttribute('data-label') || '') === lab.value);
   });
 }

 function reset(){ page = 1; render(); }
 q.addEventListener('input', reset);
 lab.addEventListener('change', reset);
 verdict.addEventListener('change', reset);
 conf.addEventListener('change', reset);
 auto.addEventListener('input', function(){ $('bav').textContent = auto.value; reset(); });
 sort.addEventListener('change', reset);
 $('bprev').addEventListener('click', function(){ if (page > 1){ page--; render(); } });
 $('bnext').addEventListener('click', function(){ page++; render(); });
 document.querySelectorAll('#bchips .classchip').forEach(function(b){
   b.addEventListener('click', function(){
     lab.value = b.getAttribute('data-label') || '';
     reset();
   });
 });
 $('bcsv').addEventListener('click', function(){
   const rows = sorted(D.filter(match));
   const head = ['src','country','class','verdict','risk','sessions','automation_score','confidence','first','last','window'];
   const lines = [head.join(',')];
   rows.forEach(function(d){
     const vals = [d.src, d.country, d.label, d.verdict, d.risk, d.sessions, d.auto, d.conf, d.first, d.last, d.span];
     lines.push(vals.map(function(v){ return '"' + String(v == null ? '' : v).replace(/"/g, '""') + '"'; }).join(','));
   });
   const blob = new Blob([lines.join('\\n')], {type: 'text/csv;charset=utf-8'});
   const a = document.createElement('a');
   a.href = URL.createObjectURL(blob);
   a.download = 'velma-behaviour-cases.csv';
   document.body.appendChild(a); a.click(); a.remove();
   setTimeout(function(){ URL.revokeObjectURL(a.href); }, 1000);
 });
 render();
})();
"""


def _span_label(seconds):
    seconds = int(seconds or 0)
    hours, rem = divmod(seconds, 3600)
    minutes = rem // 60
    return f"{hours}h {minutes:02d}m" if hours else f"{minutes}m"


def page_behavior(B):
    if not B or not B.get("cases"):
        return layout("Behaviour", "<h1>Behaviour</h1><p class='meta'>No behaviour data. "
                      "Run <code>tools/pan_behavior.py</code>.</p>", "behavior")
    all_cases = B["cases"]
    cases = [c for c in all_cases if c["label"] != "background"]
    cases.sort(key=lambda c: (-c["risk"], -c["sessions"]))
    routine = len(all_cases) - len(cases)
    verdicts = collections.Counter(c["verdict"] for c in cases)
    families = collections.Counter(c["verdict"].split(" (")[0] for c in cases)
    classes = collections.Counter(c["label"] for c in cases)
    confs = collections.Counter(c.get("confidence") or "low" for c in cases)
    sessions = sum(int(c.get("sessions") or 0) for c in cases)
    auto70 = sum(1 for c in cases if int(c.get("automation_score") or 0) >= 70)
    meta = B.get("meta") or {}

    data = [{
        "src": c["src"],
        "country": c.get("country") or "",
        "label": c["label"],
        "verdict": c["verdict"],
        "risk": float(c["risk"]),
        "sessions": int(c.get("sessions") or 0),
        "auto": int(c.get("automation_score") or 0),
        "conf": (c.get("confidence") or "").lower(),
        "first": c.get("first") or "",
        "last": c.get("last") or "",
        "span": _span_label(c.get("span_s")),
        "flags": list(c.get("flags") or []),
    } for c in cases]

    chips = [f"<button class='classchip' data-label=''>All <b>{len(cases):,}</b></button>"]
    for label, n in sorted(classes.items(), key=lambda x: (-x[1], x[0])):
        chips.append(
            f"<button class='classchip' data-label='{esc(label)}' "
            f"title='{esc(CLASS_INFO.get(label, ('', ''))[1])}'>"
            f"{esc(class_name(label))} <b>{n:,}</b></button>"
        )
    class_opts = "".join(
        f"<option value='{esc(label)}'>{esc(class_name(label))} ({n:,})</option>"
        for label, n in sorted(classes.items(), key=lambda x: (-x[1], x[0]))
    )
    verdict_opts = "".join(
        f"<option value='{esc(v)}'>{esc(v)} ({n:,})</option>"
        for v, n in sorted(verdicts.items(), key=lambda x: (-x[1], x[0]))
    )
    bands_data = [("0–24", 0), ("25–49", 0), ("50–74", 0), ("75–100", 0)]
    band_counts = {"0–24": 0, "25–49": 0, "50–74": 0, "75–100": 0}
    for c in cases:
        score = int(c.get("automation_score") or 0)
        key = "0–24" if score < 25 else "25–49" if score < 50 else "50–74" if score < 75 else "75–100"
        band_counts[key] += 1
    automation_bars = [(label, band_counts[label]) for label, _ in bands_data]

    body = f"""
<div class='pagehead'>
  <div><h1>Behavioural analysis</h1>
    <div class='sub'>What each flagged source appears to be doing, with the timing and session signals behind the verdict.</div></div>
  <div><a class='btn ghost' href='/investigate'>All cases</a>
       <a class='btn ghost' href='/events.csv'>Session CSV</a></div>
</div>
<div class='statusline'>
  <span><b>{esc(str(meta.get('start') or ''))}</b> → <b>{esc(str(meta.get('end') or ''))}</b></span>
  <span><b>{len(cases):,}</b> flagged</span>
  <span><b>{routine:,}</b> routine sources hidden</span>
  <span><b>{sessions:,}</b> sessions covered</span>
</div>

<div class='figures'>
  <div><b>{len(cases):,}</b><span>flagged sources</span></div>
  <div><b>{sessions:,}</b><span>sessions</span></div>
  <div><b>{confs.get('high', 0):,}</b><span>high-confidence verdicts</span></div>
  <div><b>{auto70:,}</b><span>automation score ≥ 70</span></div>
</div>

<div class='note'>Automation is inferred from timing, payload size, port sequence and session
endings. PAN-OS TRAFFIC logs carry no user-agent, payload or keystrokes, so an LLM-driven agent is
indistinguishable from a slow interactive human here. Treat every verdict as an inference, not proof.</div>

<details class='how'>
  <summary>Where this data comes from &amp; how to read it</summary>
  <div class='howgrid'>
    <div><h3>Pipeline</h3>
      <p class='meta'>PAN-OS TRAFFIC export → <code>tools/pan_behavior.py</code> → <code>behavior.json</code>
      → <code>tools/import_analysis.py</code> → SQLite <code>behavior_cases</code> table. Only the
      active run is shown; routine sources are hidden to keep the review list short.</p></div>
    <div><h3>Columns</h3>
      <ul class='howlist'>
        <li><b>Risk</b> — rule-based 0–100 score. High ≥ 30, medium 18–29.9, low &lt; 18.</li>
        <li><b>Verdict</b> — the behaviour family the timing and session shape most resemble.</li>
        <li><b>Class</b> — the pipeline label behind the risk score, not a confirmed attack.</li>
        <li><b>Automation</b> — 0–100; higher means more machine-like timing and consistency.</li>
        <li><b>Confidence</b> — how strongly the evidence supports the verdict (high/medium/low).</li>
        <li><b>Window</b> — first to last observed wall-clock time and total active span.</li>
      </ul></div>
    <div><h3>Drill down</h3>
      <p class='meta'><em>case</em> opens the compact case file, <em>graph</em> replays the steps,
      <em>dossier</em> shows all traffic, and <em>sessions</em> filters the raw log.
      Raw data: <a href='/events'>/events</a> · <a href='/sources'>/sources</a> ·
      <a href='/events.csv'>/events.csv</a>.</p></div>
  </div>
</details>

<h2>Verdict families</h2>
<div class='card'>{bars(families.most_common(10), "#bc8cff", 1100, unit="sources")}</div>

<h2>Automation score distribution</h2>
<div class='card'>{bars(automation_bars, "#f0883e", 1100, unit="sources")}
  <div class='legendline'><span><i class='dot lo'></i> 0–24 human-like</span>
  <span><i class='dot md'></i> 25–69 mixed</span>
  <span><i class='dot hi'></i> 70–100 machine-like</span></div></div>

<h2>Flagged cases</h2>
<div class='chips' id='bchips'>{''.join(chips)}</div>

<div class='toolbar'>
  <input id='bq' type='search' placeholder='Search IP, country, verdict or flag'>
  <select id='blab'><option value=''>All classes</option>{class_opts}</select>
  <select id='bverdict' style='max-width:360px'><option value=''>All verdicts</option>{verdict_opts}</select>
  <label class='rangebox'>min automation <input id='bauto' type='range' min='0' max='100' value='0' step='5'><b id='bav'>0</b></label>
  <select id='bconf'><option value=''>All confidence</option>
    <option value='high'>High</option><option value='medium'>Medium</option><option value='low'>Low</option></select>
  <select id='bsort'>
    <option value='risk'>Risk: high → low</option>
    <option value='auto'>Automation: high → low</option>
    <option value='sessions'>Sessions: high → low</option>
    <option value='recent'>Most recently seen</option>
  </select>
  <button class='btn ghost' id='bcsv' type='button'>Export filtered CSV</button>
</div>
<div class='legendline'>
  <span>Showing <b id='bfrom'>0</b>–<b id='bto'>0</b> of <b id='bshown'>0</b> matching</span>
  <span><i class='dot hi'></i> risk ≥ 30</span>
  <span><i class='dot md'></i> risk 18–29.9</span>
  <span><i class='dot lo'></i> risk &lt; 18</span>
</div>

<table>
  <thead><tr>
    <th title='Rule-based 0–100 score. High ≥ 30, medium ≥ 18.'>Risk</th>
    <th>Source</th><th>Country</th><th>Verdict</th>
    <th title='Pipeline class label behind the risk score.'>Class</th>
    <th class='num'>Sessions</th>
    <th title='0–100: higher means more machine-like timing and consistency.'>Automation</th>
    <th title='How strongly the evidence supports the verdict.'>Confidence</th>
    <th>Window</th><th>Open</th>
  </tr></thead>
  <tbody id='brows'><tr><td colspan='10' class='emptyrow'>Loading…</td></tr></tbody>
</table>
<div class='pager'>
  <button class='btn ghost' id='bprev' type='button'>← Prev</button>
  <button class='btn ghost' id='bnext' type='button'>Next →</button>
  <span class='pg' id='bpage'>Page 1</span>
</div>
<script>window.__BEH_DATA__={json.dumps(data)};window.__SRC_INFO__={json.dumps(CLASS_INFO)};{BEHAVIOR_JS}</script>
"""
    return layout("Behaviour", body, "behavior")


def page_case(B, ip, C=None):
    case = next((x for x in (B or {}).get("cases", []) if x["src"] == ip), None)
    if not case:
        return layout("Case file", f"<h1 class='mono'>{esc(ip)}</h1><div class='empty'>"
                      f"No behavioural case for this source. "
                      f"<a href='/investigate/{esc(ip)}'>Open the dossier</a>.</div>", "investigate")
    prediction = next((x for x in C["predictions"] if x["src"] == ip), None) if C else None
    return layout(f"Case {ip}",
                  triage_panel(case, prediction) + cases.casefile(case, prediction),
                  "investigate")


EVENT_FILTERS = ("src", "dst", "dport", "sport", "proto", "app",
                 "action", "end", "rule", "q", "from", "to", "minbytes",
                 "order", "sort")


def parse_filters(qs):
    return {k: (qs.get(k) or [""])[0].strip() for k in EVENT_FILTERS}


@functools.lru_cache(maxsize=256)
def _port_ranges(spec):
    ranges = []
    for part in re.split(r"[,\s]+", spec.strip()):
        if not part:
            continue
        m = re.fullmatch(r"(\d+)\s*-\s*(\d+)", part)
        if m:
            ranges.append((int(m.group(1)), int(m.group(2))))
        elif part.isdigit():
            ranges.append((int(part), int(part)))
        else:
            return None
    return ranges


def _port_match(spec, port):
    if not spec:
        return True
    try:
        p = int(port)
    except (TypeError, ValueError):
        return spec.lower() in str(port).lower()
    ranges = _port_ranges(spec)
    if ranges is None:
        return spec.lower() in str(port).lower()
    return any(lo <= p <= hi for lo, hi in ranges)


def _parse_ts(s):
    s = (s or "").strip().replace("T", " ")
    if not s:
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            return datetime.datetime.strptime(s, fmt).timestamp()
        except ValueError:
            pass
    return None


def filter_events(ev, f):
    matches = []
    tokens = [t for t in f["q"].lower().replace("/", " ").replace(":", " ").split() if t]
    lo = _parse_ts(f.get("from", ""))
    hi = _parse_ts(f.get("to", ""))
    try:
        minb = int(f.get("minbytes") or 0)
    except ValueError:
        minb = 0
    src_q = f["src"].lower()
    dst_q = f["dst"].lower()
    dport_spec = f["dport"]
    sport_spec = f["sport"]
    for src, rows in ev.items():
        if src_q and src_q not in src.lower():
            continue
        for e in rows:
            ts, dst, dport, sport, proto, app, action, nbytes, elapsed, end, rule = e
            if dst_q and dst_q not in str(dst).lower():
                continue
            if dport_spec and not _port_match(dport_spec, dport):
                continue
            if sport_spec and not _port_match(sport_spec, sport):
                continue
            if f["proto"] and f["proto"].lower() not in str(proto).lower():
                continue
            if f["app"] and f["app"].lower() not in str(app).lower():
                continue
            if f["action"] and f["action"].lower() not in str(action).lower():
                continue
            if f["end"] and f["end"].lower() not in str(end).lower():
                continue
            if f["rule"] and f["rule"].lower() not in str(rule).lower():
                continue
            if lo is not None and ts < lo:
                continue
            if hi is not None and ts > hi:
                continue
            if minb and nbytes < minb:
                continue
            if tokens:
                stamp = datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")
                hay = " ".join(str(x) for x in (
                    src, dst, dport, sport, proto, app, action, end, rule,
                    nbytes, stamp)).lower()
                if not all(t in hay for t in tokens):
                    continue
            matches.append((ts, src, dst, dport, sport, proto, app, action,
                            nbytes, elapsed, end, rule))
    sort = f.get("sort") or "ts"
    keys = {
        "ts": lambda x: x[0],
        "bytes": lambda x: x[8],
        "dport": lambda x: int(x[2]) if str(x[2]).isdigit() else 0,
        "sport": lambda x: int(x[3]) if str(x[3]).isdigit() else 0,
        "src": lambda x: x[1],
        "app": lambda x: str(x[5]),
    }
    matches.sort(key=keys.get(sort, keys["ts"]), reverse=(f["order"] != "asc"))
    return matches


def events_csv(ev, qs):
    f = parse_filters(qs)
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["time", "source", "destination", "dport", "sport", "proto",
                "app", "action", "bytes", "elapsed", "end_reason", "rule"])
    for ts, src, dst, dport, sport, proto, app, action, nbytes, elapsed, end, rule in filter_events(ev, f):
        w.writerow([datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S"),
                    src, dst, dport, sport, proto, app, action, nbytes,
                    elapsed, end, rule])
    return out.getvalue()


def page_events(R, ev, qs, S=None):
    def one(k):
        return (qs.get(k) or [""])[0].strip()

    f = parse_filters(qs)
    try:
        page = max(1, int(one("page") or 1))
    except ValueError:
        page = 1
    try:
        per = min(500, max(20, int(one("per") or 100)))
    except ValueError:
        per = 100

    matches = filter_events(ev, f)
    total = len(matches)
    pages = max(1, (total + per - 1) // per)
    page = min(page, pages)
    chunk = matches[(page - 1) * per: page * per]

    def params(over=None, drop=None):
        p = {k: v for k, v in f.items() if v and k != drop}
        if over:
            p.update({k: v for k, v in over.items() if v})
        return p

    dparams = params()
    b = ["<h1>Session Explorer</h1>",
         f"<div class='sub'>{total:,} matching sessions of "
         f"{sum(len(v) for v in ev.values()):,} · page {page}/{pages} · "
         f"<a href='/events.csv?{urllib.parse.urlencode(dparams)}'>download matching CSV</a></div>"]

    # active filters with one-click removal
    active = [(k, v) for k, v in f.items() if v and k not in ("order", "sort")]
    if active:
        b.append("<div class='chips' style='margin-bottom:10px'>")
        for k, v in active:
            rest = params(drop=k)
            url = "/events?" + urllib.parse.urlencode(rest) if rest else "/events"
            b.append(f"<span class='chip' style='border-left-color:#d29922'>"
                     f"<b>{esc(k)}</b><span class='mono'>{esc(v)}</span>"
                     f"<a href='{url}' title='remove filter'>×</a></span>")
        b.append(f"<a class='meta' href='/events' style='align-self:center'>"
                 f"clear all</a></div>")

    # quick filters from the dataset
    if S:
        b.append("<div class='meta' style='margin:6px 0'>quick: ")
        for p, n, _, _ in S["ports"][:8]:
            b.append(f"<a class='tag' href='/events?{urllib.parse.urlencode(params(over={'dport': str(p)}))}'>{p} · {n:,}</a> ")
        for a, n in S["apps"].most_common(6):
            if a:
                b.append(f"<a class='tag' href='/events?{urllib.parse.urlencode(params(over={'app': a}))}'>"
                         f"{esc(a)} · {n:,}</a> ")
        b.append("</div>")

    fields = [
        ("q", "text search (all fields)", "text", "IP, port, app, rule…"),
        ("src", "source IP", "text", "e.g. 203.0.113.45"),
        ("dst", "destination IP", "text", "partial match"),
        ("dport", "dest port(s)", "text", "445 or 1-1024 or 80,443"),
        ("sport", "source port(s)", "text", "any / list / range"),
        ("proto", "protocol", "text", "tcp / udp"),
        ("app", "application", "text", "ssl, ms-rdp…"),
        ("action", "action", "text", "allow / deny"),
        ("end", "end reason", "text", "tcp-rst-from-client…"),
        ("rule", "rule name", "text", "partial match"),
        ("from", "from time", "datetime-local", ""),
        ("to", "to time", "datetime-local", ""),
        ("minbytes", "min bytes", "number", "0"),
    ]
    b.append("<form method='get' action='/events' class='card filters'>")
    for name, label, typ, ph in fields:
        val = f[name]
        if typ == "datetime-local":
            val = val.replace(" ", "T")
        b.append(f"<label class='meta'>{esc(label)}"
                 f"<input name='{name}' type='{typ}' value='{esc(val)}' "
                 f"placeholder='{esc(ph)}'></label>")
    b.append("<label class='meta'>sort by"
             "<select name='sort'>")
    for key, label in [("ts", "time"), ("bytes", "bytes"), ("dport", "dest port"),
                       ("sport", "source port"), ("src", "source IP"), ("app", "app")]:
        b.append(f"<option value='{key}'"
                 f"{' selected' if (f['sort'] or 'ts') == key else ''}>{label}</option>")
    b.append("</select></label>")
    b.append("<label class='meta'>order<select name='order'>"
             f"<option value='desc'{' selected' if f['order'] != 'asc' else ''}>newest / largest first</option>"
             f"<option value='asc'{' selected' if f['order'] == 'asc' else ''}>oldest / smallest first</option>"
             "</select></label>")
    b.append("<label class='meta'>per page<select name='per'>")
    for n in (50, 100, 250, 500):
        b.append(f"<option value='{n}'{' selected' if per == n else ''}>{n}</option>")
    b.append("</select></label>")
    b.append("<button style='padding:8px 16px'>filter</button>"
             "<a href='/events' class='meta' style='padding:8px'>reset</a></form>")

    def page_url(p):
        p2 = params()
        p2["per"] = str(per)
        p2["page"] = str(p)
        return "/events?" + urllib.parse.urlencode(p2)

    def sort_url(col):
        order = "desc" if (f["sort"] == col and f["order"] != "asc") else "asc"
        p2 = params(over={"sort": col, "order": order})
        return "/events?" + urllib.parse.urlencode(p2)

    b.append("<div style='margin:10px 0'>")
    if page > 1:
        b.append(f"<a href='{page_url(page-1)}'>← prev</a>")
    b.append(f"<span class='meta' style='margin:0 12px'>showing "
             f"{((page-1)*per)+1 if total else 0:,}–{min(total, page*per):,} "
             f"of {total:,}</span>")
    if page < pages:
        b.append(f"<a href='{page_url(page+1)}'>next →</a>")
    b.append("</div>")

    if not total:
        b.append("<div class='note'>No sessions match these filters. Try a "
                 "shorter IP prefix, a single port, or clear a date field. "
                 "Port fields accept <code>445</code>, <code>80,443</code> or "
                 "<code>1-1024</code>.</div>")

    b.append("<table><tr>"
             f"<th><a href='{sort_url('ts')}'>time</a></th>"
             f"<th><a href='{sort_url('src')}'>source</a></th><th>destination</th>"
             f"<th><a href='{sort_url('dport')}'>dport</a></th>"
             f"<th><a href='{sort_url('sport')}'>sport</a></th><th>proto</th>"
             f"<th><a href='{sort_url('app')}'>app</a></th><th>action</th>"
             f"<th><a href='{sort_url('bytes')}'>bytes</a></th>"
             "<th>elapsed</th><th>end</th><th>rule</th></tr>")
    for ts, src, dst, dport, sport, proto, app, action, nbytes, elapsed, end, rule in chunk:
        t = datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")
        b.append(f"<tr><td class='mono'>{t}</td>"
                 f"<td><a class='mono' href='/investigate/{esc(src)}'>{esc(src)}</a></td>"
                 f"<td class='mono'>{esc(dst)}</td><td class='mono'>{esc(dport)}</td>"
                 f"<td class='mono'>{esc(sport)}</td><td>{esc(proto)}</td>"
                 f"<td>{esc(app)}</td><td>{esc(action)}</td><td>{nbytes:,}</td>"
                 f"<td>{elapsed}</td><td class='mono'>{esc(end)}</td>"
                 f"<td class='mono'>{esc(rule)}</td></tr>")
    b.append("</table>")
    b.append("<div style='margin:14px 0'>")
    if page > 1:
        b.append(f"<a href='{page_url(page-1)}'>← prev</a>")
    if page < pages:
        b.append(f"<a href='{page_url(page+1)}' style='margin-left:12px'>next →</a>")
    b.append("</div>")
    return layout("Events", "".join(b), "events")

def page_campaigns(R):
    dmap = {d["src"]: d for d in R["dossiers"]}
    b = ["<h1>Campaigns &amp; Coordination</h1>",
         "<div class='sub'>Sources grouped by behaviour and service, plus shared cadence. "
         "Each example is numbered, colour-coded and labelled with country and session count "
         "so similar IPs stay distinguishable.</div>"]
    b.append("<h2>Campaign clusters</h2><table><tr><th>Class</th><th>Service</th>"
             "<th>Sources</th><th>Sessions</th><th>Bytes</th>"
             "<th>Example sources (number · IP · country · sessions)</th></tr>")
    for c in R["campaigns"]:
        b.append(f"<tr><td>{esc(c['label'])}</td><td>{esc(c['service'])}</td>"
                 f"<td>{c['sources']}</td><td>{c['sessions']:,}</td>"
                 f"<td>{c['bytes']/1e6:.1f} MB</td>"
                 f"<td style='min-width:360px'>{ip_chips(c['examples'], dmap)}</td></tr>")
    b.append("</table>")

    b.append("<h2>Coordinated cadence</h2>")
    b.append("<div class='note'>Sources sharing a destination port and a near-identical "
             "beacon interval are likely one operator using many IPs. Compare the numbered "
             "chips: country and session volume usually differ even when the cadence matches.</div>")
    b.append("<table><tr><th>Port</th><th>Service</th><th>Interval</th>"
             "<th>Sources</th><th>Example sources (number · IP · country · sessions)</th></tr>")
    for c in R["coordinated"]:
        b.append(f"<tr><td class='mono'>{esc(c['dport'])}</td><td>{esc(c['service'])}</td>"
                 f"<td>~{c['interval_band_s']} s</td><td>{c['sources']}</td>"
                 f"<td style='min-width:360px'>{ip_chips(c['examples'], dmap)}</td></tr>")
    b.append("</table>")
    return layout("Campaigns", "".join(b), "campaigns")


CLASS_COLORS = {
    "background": "#8b949e", "beacon": "#39c5cf",
    "credential_attack": "#f85149", "enumeration": "#d29922",
    "flood": "#bc8cff", "outbound_anomaly": "#ff7b72",
    "port_scan": "#58a6ff",
}

CLASS_MEANING = {
    "background": "Normal internet noise, or too little activity to classify.",
    "beacon": "Fixed-interval check-in to a C2 or management endpoint.",
    "credential_attack": "Repeated logins against SSH, RDP, SMB, VNC, MSSQL or similar.",
    "enumeration": "Probing a small set of ports/services to see what is open.",
    "flood": "High-rate traffic against one service (often SIP/UDP).",
    "outbound_anomaly": "An internal host talking outward: C2/exfil or a software update.",
    "port_scan": "Sweeping many destination ports on one or more hosts.",
}


def _sigmoid(z):
    if z < -60:
        return 0.0
    if z > 60:
        return 1.0
    return 1.0 / (1.0 + math.exp(-z))


def class_legend():
    items = "".join(
        f"<span><i class='dot' style='background:{col}'></i>{esc(name)}</span>"
        for name, col in CLASS_COLORS.items())
    return f"<div class='legend'>{items}</div>"


def sigmoid_svg(w=760, h=230):
    ml, mr, mt, mb = 56, 16, 14, 42
    pw, ph = w - ml - mr, h - mt - mb
    def X(z):
        return ml + pw * (z + 8) / 16
    def Y(p):
        return mt + ph - ph * p
    o = [f'<svg role="img" width="100%" viewBox="0 0 {w} {h}" '
         f'style="max-width:{w}px;height:auto">']
    for p in (0, .25, .5, .75, 1):
        y = Y(p)
        o.append(f'<line x1="{ml}" y1="{y:.1f}" x2="{w-mr}" y2="{y:.1f}" '
                 f'stroke="#2c3444" stroke-dasharray="3 4"/>')
        o.append(f'<text x="{ml-8}" y="{y+4:.1f}" class="lbl" '
                 f'text-anchor="end">{p:.2f}</text>')
    for z in (-8, -4, 0, 4, 8):
        x = X(z)
        o.append(f'<line x1="{x:.1f}" y1="{mt+ph}" x2="{x:.1f}" y2="{mt+ph+4}" '
                 f'stroke="#484f58"/>')
        o.append(f'<text x="{x:.1f}" y="{h-18}" class="lbl" '
                 f'text-anchor="middle">{z:+d}</text>')
    pts = " ".join(f"{X(-8+16*i/160):.1f},{Y(_sigmoid(-8+16*i/160)):.1f}"
                   for i in range(161))
    o.append(f'<polyline fill="none" stroke="#58a6ff" stroke-width="2" '
             f'points="{pts}"/>')
    y50 = Y(.5)
    o.append(f'<line x1="{ml}" y1="{y50:.1f}" x2="{w-mr}" y2="{y50:.1f}" '
             f'stroke="#d29922" stroke-dasharray="5 4"/>')
    o.append(f'<text x="{w-mr}" y="{y50-6:.1f}" class="lbl" '
             f'text-anchor="end">decision threshold 0.5</text>')
    o.append(f'<line x1="{ml}" y1="{mt}" x2="{ml}" y2="{mt+ph}" stroke="#484f58"/>')
    o.append(f'<line x1="{ml}" y1="{mt+ph}" x2="{w-mr}" y2="{mt+ph}" stroke="#484f58"/>')
    o.append(f'<text x="{ml+pw/2:.1f}" y="{h-4}" class="lbl" '
             f'text-anchor="middle">z = intercept + sum(weight x standardised feature)</text>')
    o.append(f'<text x="14" y="{mt+ph/2:.1f}" class="lbl" text-anchor="middle" '
             f'transform="rotate(-90 14 {mt+ph/2:.1f})">p(attack)</text>')
    o.append("</svg>")
    return "".join(o)


def scatter_svg(points, w=1000, h=380):
    points = points or []
    if not points:
        return "<p class='meta'>no sample available</p>"
    ml, mr, mt, mb = 64, 18, 16, 50
    pw, ph = w - ml - mr, h - mt - mb
    xmax = max(p["x"] for p in points) or 1
    ymax = max(p["y"] for p in points) or 1
    def X(v):
        return ml + pw * min(1.0, max(0.0, v / xmax))
    def Y(v):
        return mt + ph - ph * min(1.0, max(0.0, v / ymax))
    o = [f'<svg role="img" width="100%" viewBox="0 0 {w} {h}" '
         f'style="max-width:{w}px;height:auto">']
    for k in range(5):
        frac = k / 4
        x = ml + pw * frac
        y = mt + ph - ph * frac
        o.append(f'<line x1="{x:.1f}" y1="{mt}" x2="{x:.1f}" y2="{mt+ph}" '
                 f'stroke="#2c3444" stroke-dasharray="3 4"/>')
        o.append(f'<text x="{x:.1f}" y="{h-22}" class="lbl" '
                 f'text-anchor="middle">{xmax*frac:.1f}</text>')
        o.append(f'<line x1="{ml}" y1="{y:.1f}" x2="{w-mr}" y2="{y:.1f}" '
                 f'stroke="#2c3444" stroke-dasharray="3 4"/>')
        o.append(f'<text x="{ml-8}" y="{y+4:.1f}" class="lbl" '
                 f'text-anchor="end">{ymax*frac:.1f}</text>')
    for p in points:
        col = CLASS_COLORS.get(p["label"], "#8b949e")
        o.append(f'<circle cx="{X(p["x"]):.1f}" cy="{Y(p["y"]):.1f}" r="3.2" '
                 f'fill="{col}" opacity=".72">'
                 f'<title>{esc(p["label"])} · x={p["x"]} · y={p["y"]} · '
                 f'p(attack)={p.get("p", 0)}</title></circle>')
    o.append(f'<line x1="{ml}" y1="{mt}" x2="{ml}" y2="{mt+ph}" stroke="#484f58"/>')
    o.append(f'<line x1="{ml}" y1="{mt+ph}" x2="{w-mr}" y2="{mt+ph}" stroke="#484f58"/>')
    o.append(f'<text x="{ml+pw/2:.1f}" y="{h-4}" class="lbl" '
             f'text-anchor="middle">log1p(sessions): activity volume (higher = more sessions)</text>')
    o.append(f'<text x="16" y="{mt+ph/2:.1f}" class="lbl" text-anchor="middle" '
             f'transform="rotate(-90 16 {mt+ph/2:.1f})">port entropy (bits): diversity of destination ports</text>')
    o.append("</svg>")
    return "".join(o)


def hist_svg(H, w=900, h=280):
    bins = H.get("bins") or []
    atk = H.get("attack") or []
    bg = H.get("background") or []
    if not bins:
        return "<p class='meta'>no probability data</p>"
    ml, mr, mt, mb = 58, 16, 14, 52
    pw, ph = w - ml - mr, h - mt - mb
    mx = max([a + b for a, b in zip(atk, bg)] or [1]) or 1
    n = len(bins)
    bw = pw / n
    o = [f'<svg role="img" width="100%" viewBox="0 0 {w} {h}" '
         f'style="max-width:{w}px;height:auto">']
    for k in range(5):
        frac = k / 4
        y = mt + ph - ph * frac
        o.append(f'<line x1="{ml}" y1="{y:.1f}" x2="{w-mr}" y2="{y:.1f}" '
                 f'stroke="#2c3444" stroke-dasharray="3 4"/>')
        o.append(f'<text x="{ml-8}" y="{y+4:.1f}" class="lbl" '
                 f'text-anchor="end">{compact_num(mx*frac)}</text>')
    for i in range(n):
        x = ml + bw * i
        for j, (series, col, off) in enumerate(((bg, "#8b949e", 0),
                                                (atk, "#f85149", 1))):
            v = series[i] if i < len(series) else 0
            bh = ph * v / mx
            o.append(f'<rect x="{x+3+off*bw/2:.1f}" y="{mt+ph-bh:.1f}" '
                     f'width="{bw/2-4:.1f}" height="{bh:.1f}" fill="{col}" '
                     f'opacity=".85"><title>p {bins[i]:.1f}-{bins[i]+0.1:.1f}: '
                     f'{v} sources</title></rect>')
        o.append(f'<text x="{x+bw/2:.1f}" y="{h-24}" class="lbl" '
                 f'text-anchor="middle">{bins[i]:.1f}</text>')
    o.append(f'<line x1="{ml}" y1="{mt+ph}" x2="{w-mr}" y2="{mt+ph}" stroke="#484f58"/>')
    o.append(f'<text x="{ml+pw/2:.1f}" y="{h-4}" class="lbl" '
             f'text-anchor="middle">predicted probability of attack (0 = background, 1 = attack)</text>')
    o.append(f'<text x="14" y="{mt+ph/2:.1f}" class="lbl" text-anchor="middle" '
             f'transform="rotate(-90 14 {mt+ph/2:.1f})">sources in test set</text>')
    o.append("</svg>")
    return "".join(o)


def meter(value, color="#58a6ff"):
    p = max(0, min(100, 100 * float(value)))
    return f"<div class='meter'><i style='width:{p:.0f}%;background:{color}'></i></div>"


def score_color(v):
    return "#3fb950" if v >= 0.85 else ("#d29922" if v >= 0.6 else "#f85149")


def _class_params(qs):
    try:
        page = max(1, int((qs.get("page") or ["1"])[0] or 1))
    except ValueError:
        page = 1
    return {
        "q": (qs.get("q") or [""])[0].strip(),
        "cls": (qs.get("cls") or [""])[0],
        "conf": (qs.get("conf") or [""])[0],
        "only": (qs.get("only") or [""])[0],
        "page": page,
    }


def _class_filtered(C, qs):
    p = _class_params(qs)
    q = p["q"].lower()
    out = []
    for x in C["predictions"]:
        if p["cls"] and x["predicted"] != p["cls"]:
            continue
        if p["conf"] and x["confidence"] != p["conf"]:
            continue
        if p["only"] == "attack" and x["p_attack"] < 0.5:
            continue
        if p["only"] == "background" and x["p_attack"] >= 0.5:
            continue
        if q:
            hay = " ".join(str(x.get(k, "")) for k in
                           ("src", "predicted", "rule_label", "rule_verdict",
                            "threat_top_signature", "country")).lower()
            if q not in hay:
                continue
        out.append(x)
    return out, p


def _class_table(C, preds, params, base):
    per = 100
    pages = max(1, (len(preds) + per - 1) // per)
    page = min(params["page"], pages)
    chunk = preds[(page - 1) * per: page * per]
    q = urllib.parse.urlencode({k: params[k] for k in ("q", "cls", "conf", "only")
                                if params[k]})
    b = [f"<div class='meta'>{len(preds):,} sources · page {page}/{pages}</div>"]
    b.append("<div style='margin:8px 0'>")
    if page > 1:
        b.append(f"<a href='{base}?{q}&amp;page={page-1}'>← prev</a>")
    if page < pages:
        b.append(f"<a href='{base}?{q}&amp;page={page+1}' style='margin-left:14px'>next →</a>")
    b.append(f"<a href='/classification.csv?{q}' style='margin-left:18px'>download CSV →</a></div>")
    has_threat = any(x.get("threat_alerts") for x in C["predictions"])
    b.append("<table><tr><th>Rank</th><th>Source</th><th>Predicted</th>"
             "<th>p(attack)</th><th>Confidence</th><th>Rule label</th>"
             "<th>Risk</th><th>Sessions</th>"
             + ("<th>THREAT</th>" if has_threat else "") +
             "<th>Top reason</th></tr>")
    for x in chunk:
        reason = ""
        if x.get("reasons"):
            r = x["reasons"][0]
            reason = f"{r['label']} = {r['value']} ({r['direction']})"
        b.append(f"<tr><td>{x['rank']}</td>"
                 f"<td><a class='mono' href='/investigate/{esc(x['src'])}'>{esc(x['src'])}</a></td>"
                 f"<td><code>{esc(x['predicted'])}</code></td>"
                 f"<td>{x['p_attack']:.1%}</td>"
                 f"<td>{esc(x['confidence'])}</td>"
                 f"<td>{esc(x['rule_label'])}</td>"
                 f"<td>{x['risk']:.1f}</td><td>{x['sessions']:,}</td>"
                 + (f"<td>{x['threat_alerts']:,}</td>" if has_threat else "")
                 + f"<td class='meta'>{esc(reason)}</td></tr>")
    b.append("</table>")
    return "".join(b)


def page_classification(C, qs):
    if not C:
        return layout("Classification", "<h1>No classification data</h1>"
                      "<p class='meta'>Run <code>tools/pan_classify.py</code>.</p>",
                      "classification")
    m, bd, mc = C["meta"], C["binary"], C["multiclass"]
    preds = C["predictions"]
    attacks = [x for x in preds if x["p_attack"] >= 0.5]
    high = [x for x in attacks if x["confidence"] == "high"]
    b = ["<h1>ML Classification</h1>",
         f"<div class='sub'>{m['rows']:,} sources · {m['train']:,} train · "
         f"{m['test']:,} test · {len(m['features'])} features · "
         f"{esc(m['model'])}</div>",
         "<div class='note'><b>Weak labels.</b> The classifier is trained on "
         "rule-derived labels. It measures how well the model reproduces that "
         "taxonomy, not whether an unknown source is malicious. Use it as triage "
         "evidence alongside the rule verdict and raw sessions.</div>"]
    b.append("<div class='kpis'>")
    for n, l in [(f"{len(attacks):,}", "predicted attack"),
                 (f"{len(high):,}", "high confidence"),
                 (f"{mc['macro_f1']:.2f}", "macro F1 (evaluated)"),
                 (f"{bd['roc_auc']:.3f}", "ROC-AUC"),
                 (f"{bd['pr_auc']:.3f}", "PR-AUC"),
                 (f"{bd['precision']:.0%} / {bd['recall']:.0%}", "precision / recall")]:
        b.append(f"<div class='kpi'><div class='n'>{n}</div><div class='l'>{l}</div></div>")
    b.append("</div>")
    b.append(f"<p class='meta'>Split: {esc(m['split'])}. "
             f"Generated {esc(m['generated'])}. "
             "<a href='/classification-report'>generated report →</a></p>")

    b.append("<h2>Binary detector — attack vs background</h2>")
    b.append("<div class='grid2'><div class='card'><h3 style='margin-top:0'>"
             "Held-out performance</h3><table><tr><th>Metric</th><th>Value</th></tr>")
    for label, key in [("precision", "precision"), ("recall", "recall"),
                       ("F1", "f1"), ("accuracy", "accuracy"),
                       ("balanced accuracy", "balanced_accuracy"),
                       ("ROC-AUC", "roc_auc"), ("PR-AUC", "pr_auc")]:
        b.append(f"<tr><td>{label}</td><td>{bd[key]}</td></tr>")
    b.append("</table></div><div class='card'><h3 style='margin-top:0'>"
             "Confusion matrix</h3><table><tr><th>actual</th><th>pred background</th>"
             "<th>pred attack</th></tr>")
    b.append(f"<tr><td>background</td><td>{bd['tn']:,}</td><td>{bd['fp']:,}</td></tr>")
    b.append(f"<tr><td>attack</td><td>{bd['fn']:,}</td><td>{bd['tp']:,}</td></tr>")
    b.append("</table><div class='meta'>Positive class = any non-background "
             "rule label. Threshold 0.5.</div></div></div>")
    b.append("<h3>Probability calibration</h3>")
    b.append("<div class='card'>" + hist_svg(bd.get("probability_histogram") or {}) +
             "<div class='legend'><span><i class='dot' style='background:#8b949e'></i>"
             "background (actual)</span><span><i class='dot' style='background:#f85149'>"
             "</i>attack (actual)</span></div></div>")

    b.append("<h2>Multi-class behaviour</h2>")
    b.append(f"<div class='sub'>accuracy {mc['accuracy']:.1%} · macro F1 "
             f"{mc['macro_f1']:.3f} (evaluated classes) · weighted F1 "
             f"{mc['weighted_f1']:.3f}</div>")
    b.append("<table><tr><th>Class</th><th>Support</th><th>Precision</th>"
             "<th>Recall</th><th>F1</th></tr>")
    for c, v in mc["per_class"].items():
        b.append(f"<tr><td><code>{esc(c)}</code></td><td>{v['support']}</td>"
                 f"<td>{v['precision']:.3f}</td><td>{v['recall']:.3f}</td>"
                 f"<td>{v['f1']:.3f}</td></tr>")
    b.append("</table>")
    b.append("<h3>Confusion matrix</h3><table><tr><th>actual ↓ / predicted →</th>")
    for c in mc["classes"]:
        b.append(f"<th>{esc(c)}</th>")
    b.append("</tr>")
    for a in mc["classes"]:
        vals = [mc["confusion"].get(f"{a}|{p}", 0) for p in mc["classes"]]
        mx = max(vals) or 1
        b.append(f"<tr><td><code>{esc(a)}</code></td>")
        for p, v in zip(mc["classes"], vals):
            alpha = 0.08 + 0.55 * (v / mx)
            b.append(f"<td style='background:rgba(88,166,255,{alpha:.2f})'>{v}</td>")
        b.append("</tr>")
    b.append("</table><div class='meta'>Rows with support 0 cannot be evaluated; "
             "they are retained in the model output for future data.</div>")

    b.append("<h2>What the classifier uses</h2>")
    b.append("<div class='grid2'><div><div class='card'>" +
             bars([(x["feature"], x["weight"]) for x in C["feature_importance"][:12]],
                  "#58a6ff", 700, "coefficient") +
             "<div class='meta'>Positive weights push toward attack; negative "
             "weights push toward background. Coefficients are on standardized "
             "features, so they are comparable.</div></div></div>")
    b.append("<div><h3>Strongest signals per class</h3><table><tr><th>Class</th>"
             "<th>Feature</th><th>Weight</th></tr>")
    for c, vals in C.get("class_importance", {}).items():
        for x in vals[:3]:
            b.append(f"<tr><td><code>{esc(c)}</code></td>"
                     f"<td>{esc(x['feature'])}</td><td>{x['weight']:+.3f}</td></tr>")
    b.append("</table></div></div>")

    p = _class_params(qs)
    b.append("<h2>Prediction explorer</h2>")
    b.append("<form method='get' action='/classification' class='card'>"
             f"<input name='q' value='{esc(p['q'])}' placeholder='IP, rule label, signature…' style='min-width:280px'> "
             "<select name='cls'><option value=''>all classes</option>" +
             "".join(f"<option value='{esc(c)}'{' selected' if p['cls']==c else ''}>{esc(c)}</option>"
                     for c in mc["classes"]) +
             "</select> <select name='conf'><option value=''>all confidence</option>" +
             "".join(f"<option value='{c}'{' selected' if p['conf']==c else ''}>{c}</option>"
                     for c in ("high", "medium", "low")) +
             "</select> <select name='only'><option value=''>all sources</option>"
             f"<option value='attack'{' selected' if p['only']=='attack' else ''}>predicted attack</option>"
             f"<option value='background'{' selected' if p['only']=='background' else ''}>predicted background</option>"
             "</select> <button type='submit'>filter</button> "
             "<a href='/classification'>reset</a></form>")
    filtered, params = _class_filtered(C, qs)
    b.append(_class_table(C, filtered, params, "/classification"))
    return layout("Classification", "".join(b), "classification")


def classification_csv(C, qs):
    preds, _ = _class_filtered(C, qs)
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["rank", "src", "predicted", "p_attack", "confidence",
                "rule_label", "rule_verdict", "risk", "sessions",
                "threat_alerts", "threat_critical", "threat_high",
                "threat_top_signature", "top_reason"])
    for x in preds:
        reason = x["reasons"][0]["label"] + "=" + str(x["reasons"][0]["value"]) if x.get("reasons") else ""
        w.writerow([x["rank"], x["src"], x["predicted"], x["p_attack"],
                    x["confidence"], x["rule_label"], x["rule_verdict"],
                    x["risk"], x["sessions"], x["threat_alerts"],
                    x["threat_critical"], x["threat_high"],
                    x["threat_top_signature"], reason])
    return out.getvalue().encode()


def ml_body(M, B=None):
    if not M:
        return ("<h1>ML models</h1><div class='empty'>No model metrics yet. "
                "Run <code>tools/pan_ml.py</code>.</div>")
    bd = M["binary_detector"]
    mc = M["multiclass"]
    mk = M["markov_next_stage"]
    cases = (B or {}).get("cases", [])
    vc = collections.Counter(c["verdict"] for c in cases)
    nonbg = [c for c in cases if not c["verdict"].startswith("background")]

    def vcount(*needles):
        return sum(n for v, n in vc.items()
                   if any(s in v.lower() for s in needles))

    b = ["<h2 style='margin-top:0'>How detection actually works</h2>",
         f"<div class='sub'>{M['rows']:,} sources · {M['train']:,} train · "
         f"{M['test']:,} test · one row per source · 21 features</div>"]

    b.append("<div class='note'><b>In one sentence.</b> Behaviour is classified by "
             "<b>rules</b> (pattern matching) and then learned by <b>logistic "
             "regression</b>; a <b>Markov chain</b> adds what the source is likely "
             "to do next. There is no k-means and no neural network here.</div>")

    b.append("<table><tr><th>Question</th><th>Method</th><th>Learned?</th></tr>"
             "<tr><td>Is this source malicious?</td><td>binary logistic regression"
             "</td><td>yes — weights fitted from labels</td></tr>"
             "<tr><td>What kind of behaviour is it?</td><td>7 one-vs-rest logistic "
             "regressions</td><td>yes — fitted from labels</td></tr>"
             "<tr><td>What stage comes next?</td><td>first-order Markov chain"
             "</td><td>no — counts transitions</td></tr>"
             "<tr><td>What is the verdict and why?</td><td>ordered pattern-matching "
             "rules</td><td>no — fixed thresholds</td></tr>"
             "<tr><td>How automated is it?</td><td>weighted automation score"
             "</td><td>no — points added by rules</td></tr></table>")

    # pipeline
    b.append("<div class='steps'>"
             "<div class='step'><b>1</b> PAN sessions</div>"
             "<div class='step'><b>2</b> per-source features</div>"
             "<div class='step'><b>3</b> rule labels (pattern matching)</div>"
             "<div class='step'><b>4</b> logistic regression</div>"
             "<div class='step'><b>5</b> verdict + evidence</div>"
             "<div class='step'><b>6</b> Markov next-stage</div></div>")

    # ---- logistic explained
    b.append("<h2>1. Logistic classification — the model, visually</h2>")
    b.append("<p class='explain'>The detector computes a weighted sum of the "
             "source's features, called <b>z</b>, then squashes it through the "
             "sigmoid curve below. <code>z &gt; 0</code> (p &gt; 0.5) is labelled "
             "attack. Each weight is “how much one standard deviation of that "
             "feature pushes the score”.</p>")
    b.append("<div class='grid2'><div class='card'>" + sigmoid_svg(720) +
             "<div class='meta'>Blue: p(attack) as z moves left to right. "
             "Amber dashed line: the 0.5 decision threshold.</div></div>"
             "<div class='card'><h3 style='margin-top:0'>Reading the weights</h3>"
             "<table><tr><th>Feature</th><th>Weight</th><th>Direction</th></tr>")
    for w in (M.get("top_weights") or [])[:8]:
        col = "#f85149" if w["weight"] >= 0 else "#3fb950"
        b.append(f"<tr><td class='mono'>{esc(w['feature'])}</td>"
                 f"<td style='color:{col}'>{w['weight']:+.2f}</td>"
                 f"<td class='meta'>{'raises attack score' if w['weight'] >= 0 else 'lowers attack score'}</td></tr>")
    b.append("</table><div class='meta' style='margin-top:8px'>Intercept "
             f"<code>{M.get('intercept', 0):+.2f}</code>. A source with average "
             "features starts far below 0.5; activity must add enough z to cross it."
             "</div></div></div>")

    b.append("<h3>What the model sees: every source as a point</h3>")
    b.append("<p class='explain'>Each dot is one source from the feature table. "
             "The x-axis is log(1 + sessions), the y-axis is destination-port "
             "entropy. Hover a dot for its label and predicted attack probability. "
             "Grey is background; colours are attack behaviours.</p>")
    b.append("<div class='card'>" + scatter_svg(M.get("scatter") or [], 1000, 400) +
             class_legend() +
             "<div class='meta'>Visible separation = the model can separate these "
             "two axes; overlap where dots mix is where errors happen. "
             "This is a 2-D projection — the model uses 21 dimensions.</div></div>")

    b.append("<h3>How confident is the detector on unseen sources?</h3>")
    b.append("<p class='explain'>Held-out test sources binned by predicted attack "
             "probability. A good detector pushes background to the left (near 0) "
             "and attacks to the right (near 1). The overlap in the middle is "
             "exactly the false positives and missed attacks.</p>")
    b.append("<div class='card'>" + hist_svg(M.get("probability_histogram") or {},
                                             900, 300) +
             "<div class='legend'><span><i class='dot' style='background:#8b949e'></i>"
             "background (actual)</span><span><i class='dot' style='background:#f85149'>"
             "</i>attack (actual)</span></div></div>")

    # ---- classes
    b.append("<h2>2. Behaviour classes — what the model can output</h2>")
    b.append("<p class='explain'>One-vs-rest logistic regression trains one small "
             "model per class, then picks the highest score. “Strongest signals” "
             "are that class's largest weights (per standard deviation).</p>")
    cls = M.get("class_distribution") or {}
    b.append("<table><tr><th>Class</th><th>Sources</th><th>Plain meaning</th>"
             "<th>Strongest learned signals</th><th>Fit F1</th></tr>")
    for c, n in sorted(cls.items(), key=lambda kv: -kv[1]):
        sig = (mc.get("top_weights") or {}).get(c, [])[:3]
        sigtxt = ", ".join(f"<code>{esc(x['feature'])}</code> {x['weight']:+.2f}"
                           for x in sig) or "<span class='meta'>n/a</span>"
        f1 = (mc.get("per_class") or {}).get(c, {}).get("f1")
        f1txt = (f"<span style='color:{score_color(f1)}'>{f1:.0%}</span>"
                 if f1 is not None else "<span class='meta'>n/a</span>")
        b.append(f"<tr><td><code>{esc(c)}</code></td><td>{n:,}</td>"
                 f"<td class='meta'>{esc(CLASS_MEANING.get(c, ''))}</td>"
                 f"<td>{sigtxt}</td><td>{f1txt}</td></tr>")
    b.append("</table>")
    b.append("<div class='meta'>Fit F1 is measured on the same rows the "
             "multi-class model was trained on, so it describes fit rather than "
             "generalisation. Small classes (1–5 sources) are unstable.</div>")

    # ---- rules
    b.append("<h2>3. Pattern matching — the verdict engine</h2>")
    b.append("<p class='explain'>Every source is replayed from raw sessions and "
             "matched against an ordered rule list. The first match wins. These "
             "rules produce the human-readable <b>verdict</b> and the evidence "
             "shown on <code>/case/&lt;ip&gt;</code>. They are not learned.</p>")
    b.append("<table><tr><th>Condition (first match wins)</th><th>Verdict</th>"
             "<th>Sources</th></tr>")
    rules = [
        ("background label AND risk < 10", "background / insufficient signal",
         vcount("background")),
        ("internal source (inbound = 0) or outbound_anomaly label",
         "internal outbound flow (C2/exfil vs update — verify)",
         vcount("internal outbound")),
        ("console flag OR top port 64297",
         "interactive console, or console + follow-on probing",
         vcount("console", "interactive tls")),
        ("≥20 ports AND one App-ID ≥80% AND top port <40%",
         "protocol crawler (RDP/MSSQL/SMB on random ports)",
         vcount("crawler")),
        ("≥20 destination ports", "port scanner (nmap-style or masscan-style)",
         vcount("scanner")),
        ("top port ≥60% AND ≥20 sessions",
         "credential/exploit bot, or SIP bot when UDP",
         vcount("credential/exploit", "sip")),
        ("gap CV ≤0.3 AND ≥5 sessions AND span ≥600 s",
         "scheduled beacon / bot check-in", vcount("beacon")),
    ]
    for cond, verdict, n in rules:
        b.append(f"<tr><td class='mono' style='font-size:12px'>{esc(cond)}</td>"
                 f"<td>{esc(verdict)}</td><td>{n}</td></tr>")
    b.append("</table>")
    b.append("<div class='meta'>The first row includes low-signal sources that "
             "fall through every other rule; that is why it is large.</div>")

    b.append("<h3>Automation score — how the bot/human number is built</h3>")
    b.append("<table><tr><th>Points</th><th>Condition</th></tr>")
    for pts, cond in [
        ("+25", "median gap ≤ 2 s OR peak ≥ 5 sessions/s"),
        ("+20", "≥ 20 distinct destination ports"),
        ("+15", "inter-arrival CV ≤ 0.6 (regular cadence)"),
        ("+20", "top port ≥ 70% of traffic AND ≥ 20 sessions"),
        ("+10", "≥ 50% zero-byte sessions"),
        ("+5", "port step sequentiality ≥ 0.5 (nmap-like)"),
        ("+15", "one App-ID ≥ 80% AND ≥ 20 ports (protocol crawler)"),
        ("+10", "≥ 100 sessions total"),
    ]:
        b.append(f"<tr><td style='color:#f85149;font-weight:600'>{pts}</td>"
                 f"<td>{esc(cond)}</td></tr>")
    b.append("</table>")
    b.append("<div class='meta'>Floors: crawler/bot ≥75 (high confidence) or 65 "
             "(medium); beacon ≥70; outbound ≥50. Ceilings: console ≤35, "
             "human-like ≤5. Score 0–100.</div>")

    example = max(nonbg, key=lambda c: (c["automation_score"], c["sessions"])) \
        if nonbg else None
    if example:
        ef = example["features"]
        b.append("<h3>Worked example — from raw features to verdict</h3>")
        b.append("<div class='grid2'><div class='card'>"
                 f"<div class='mono' style='font-size:15px'>{esc(example['src'])}</div>"
                 f"<div class='meta'>{esc(example['country'] or '?')} · "
                 f"{example['sessions']:,} sessions · risk {example['risk']}</div>"
                 f"<h3>{esc(example['verdict'])}</h3>"
                 f"<div class='meta'>confidence {esc(example['confidence'])} · "
                 f"automation {example['automation_score']}/100</div>"
                 "<table style='margin-top:10px'><tr><th>Feature</th><th>Value</th></tr>")
        for label, key in [
            ("destination ports", "uniq_ports"), ("top port", "top_port"),
            ("top-port share", "top_share"), ("App-ID share", "app_share"),
            ("median gap (s)", "iat_median"), ("gap CV", "iat_cv"),
            ("peak sessions/s", "peak_sec"), ("span (min)", "span_s"),
            ("zero-byte sessions", "zero_pct"), ("mean bytes", "bytes_mean"),
        ]:
            val = ef.get(key)
            if key == "span_s" and val is not None:
                val = round(val / 60)
            if key in ("top_share", "app_share", "zero_pct") and val is not None:
                val = f"{val}%"
            if key == "bytes_mean" and val is not None:
                val = f"{val:.0f} B"
            b.append(f"<tr><td>{esc(label)}</td><td class='mono'>{esc(val)}</td></tr>")
        b.append("</table></div><div class='card'><h3 style='margin-top:0'>"
                 "Evidence used</h3><ul style='padding-left:18px;margin:0'>")
        for ev in example.get("evidence", []):
            b.append(f"<li class='meta' style='margin-bottom:6px'>{esc(ev)}</li>")
        b.append("</ul><p class='meta' style='margin-top:12px'>Open "
                 f"<a href='/investigate/{esc(example['src'])}'>/case/{esc(example['src'])}</a> "
                 "for first contact, phases and the raw session log.</p></div></div>")

    b.append("<div class='note'><b>LLM vs human cannot be proven from PAN TRAFFIC "
             "logs.</b> There is no payload, user-agent, TLS fingerprint or "
             "keystroke timing in these records. Slow, irregular HTTPS from an "
             "LLM-driven browser looks the same as a person. Treat "
             "“human-like” as “low automation signal”, not proof.</div>")

    # ---- verdicts observed
    b.append("<h2>4. Verdicts observed in this dataset</h2>")
    b.append("<p class='explain'>Counts come from <code>behavior.json</code>. "
             "Background dominates; the interesting rows are the small automated "
             "families. Each example links to the full evidence page.</p>")
    b.append("<div class='card'>" +
             bars([(v, n) for v, n in vc.most_common(12) if not v.startswith("background")],
                  "#bc8cff", 1100, unit="sources") + "</div>")
    b.append("<table><tr><th>Verdict</th><th>Sources</th><th>Avg automation</th>"
             "<th>High / medium confidence</th><th>Example</th></tr>")
    for v, n in vc.most_common(14):
        if v.startswith("background"):
            continue
        group = [c for c in cases if c["verdict"] == v]
        avg = sum(c["automation_score"] for c in group) / len(group)
        hi = sum(1 for c in group if c["confidence"] == "high")
        med = sum(1 for c in group if c["confidence"] == "medium")
        ex = max(group, key=lambda c: c["risk"])
        chip = ip_chips([ex["src"]], {ex["src"]: {"country": ex["country"],
                                                  "sessions": ex["sessions"]}})
        b.append(f"<tr><td>{esc(v)}</td><td>{n}</td><td>{avg:.0f}/100</td>"
                 f"<td>{hi} / {med}</td><td>{chip}</td></tr>")
    b.append("</table>")

    b.append("<h3>Sample cases to open</h3>")
    b.append("<table><tr><th>Source</th><th>Country</th><th>Verdict</th>"
             "<th>Automation</th><th>Confidence</th><th>Sessions</th>"
             "<th>Risk</th><th></th></tr>")
    for c in sorted(nonbg, key=lambda c: (-c["automation_score"], -c["risk"]))[:12]:
        b.append(f"<tr><td><a class='mono' href='/investigate/{esc(c['src'])}'>"
                 f"{esc(c['src'])}</a></td><td>{esc(c['country'] or '?')}</td>"
                 f"<td>{esc(c['verdict'])}</td>"
                 f"<td>{c['automation_score']}/100</td>"
                 f"<td>{esc(c['confidence'])}</td><td>{c['sessions']:,}</td>"
                 f"<td>{c['risk']}</td>"
                 f"<td><a href='/investigate/{esc(c['src'])}'>evidence →</a></td></tr>")
    b.append("</table>")

    # ---- markov
    b.append("<h2>5. Markov chain — next-stage prediction</h2>")
    b.append("<p class='explain'>Events are binned per source into 5-minute "
             "windows. Each window is assigned a stage by rule (recon, probe, "
             "web, brute_force, other), then stage-to-stage counts are tallied. "
             "It is counting, not regression. High accuracy is mostly "
             "self-transitions; read the off-diagonal cells.</p>")
    trans = mk.get("transitions", {})
    stages = sorted(set(trans) | {t for tos in trans.values() for t in tos})
    maxc = max((n for tos in trans.values() for n in tos.values()), default=1) or 1
    b.append("<table class='matrix'><tr><th>from ↓ / to →</th>"
             + "".join(f"<th>{esc(s)}</th>" for s in stages) + "</tr>")
    for s in stages:
        tos = trans.get(s, {})
        total = sum(tos.values()) or 1
        b.append(f"<tr><td class='rowh'>{esc(s)}</td>")
        for t in stages:
            n = tos.get(t, 0)
            if n:
                alpha = 0.06 + 0.42 * (n / maxc)
                b.append(f"<td style='background:rgba(88,166,255,{alpha:.2f})'>"
                         f"<b>{n}</b><br><span class='meta'>{100*n/total:.0f}%</span></td>")
            else:
                b.append("<td class='meta'>·</td>")
        b.append("</tr>")
    b.append("</table>")

    # ---- quality
    b.append("<h2>6. Quality check (kept short)</h2>")
    b.append("<p class='explain'>These numbers are here for audit, not as the main "
             "story. They measure the current heuristic labels, not ground truth.</p>")
    b.append("<div class='grid3'>")
    for name, val, hint in [
        ("Attack detector F1", bd["f1"], f"precision {bd['precision']:.0%} · recall {bd['recall']:.0%}"),
        ("Behaviour macro-F1", mc["macro_f1"], "in-sample fit across classes"),
        ("Markov accuracy", mk["accuracy"], "in-sample; self-transitions inflate it"),
    ]:
        col = score_color(val)
        b.append(f"<div class='mcard'><h3>{esc(name)}</h3>"
                 f"<div class='big' style='color:{col}'>{val:.0%}</div>"
                 f"{meter(val, col)}<div class='hint'>{esc(hint)}</div></div>")
    b.append("</div>")
    b.append("<table><tr><th>Actual ↓ / predicted →</th><th>attack</th>"
             "<th>background</th></tr>"
             f"<tr><td><b>attack</b></td><td>{bd['tp']} TP</td><td>{bd['fn']} FN</td></tr>"
             f"<tr><td><b>background</b></td><td>{bd['fp']} FP</td><td>{bd['tn']} TN</td></tr>"
             "</table>")
    b.append(f"<div class='note'><b>Model caveat.</b> {esc(M.get('caveat',''))}</div>")
    b.append("<p class='meta'>Files: <code>tools/pan_ml.py</code> (models + "
             "plots), <code>tools/pan_behavior.py</code> (pattern rules), "
             "<code>analysis/ml_metrics.json</code>, "
             "<code>analysis/behavior.json</code>.</p>")
    return "".join(b)


def page_ml(M, B=None):
    return layout("ML Models", "<h1>ML models</h1>" + ml_body(M, B), "models")

def load_json(datadir, name):
    try:
        with open(os.path.join(datadir, name)) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def with_source_header(app, R, page, ip, current, stories=None, behavior=None):
    """Add the per-source view tabs, listing only views that exist for this IP."""
    if stories is None:
        stories = (load_json(app.dir, "story.json") or {}).get("sources", {})
    if behavior is None:
        behavior = app.data.load_behavior() if app is not None else {}
    cases = behavior or {}
    available = set()
    if ip in stories:
        available.add("story")
    if any(c["src"] == ip for c in cases.get("cases", [])):
        available.update(("investigate", "case"))
    if any(d["src"] == ip for d in R["dossiers"]):
        available.add("source")
    if current not in available:
        return page
    mark = "<main class='wrap'>"
    return page.replace(mark, mark + refine.source_header(ip, current, available), 1)


def load_correlation(datadir):
    try:
        with open(os.path.join(datadir, "correlation.json")) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def findings_csv(K):
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["source", "category", "status", "severity", "first_utc", "last_utc",
                "traffic_signal", "threat_signal"])
    for f in charts.priority(K):
        cells = [f["src"], f["category"], f["status"], f.get("severity", ""),
                 charts.when(f["first"], "%Y-%m-%d %H:%M:%S"),
                 charts.when(f["last"], "%Y-%m-%d %H:%M:%S"),
                 "; ".join(f["traffic"]), "; ".join(f["threat"])]
        # Log text is attacker-influenced: stop spreadsheets running it as a formula.
        w.writerow(["'" + c if c.startswith(("=", "+", "-", "@")) else c for c in cells])
    return out.getvalue()


def page_correlation(datadir, R, K=None):
    if K is None:
        K = load_correlation(datadir)
    if not K:
        return layout("Correlation", "<h1>No correlation data</h1><p class='meta'>Run "
                      "tools/pan_correlate.py first.</p>", "correlation")
    meta, found = K["meta"], K["findings"]
    loaded = meta["threat_loaded"]
    b = ["<h1>Log Correlation</h1>",
         "<div class='sub'>TRAFFIC and THREAT evidence per attack category. ACC-style "
         "context is recomputed from TRAFFIC, so it does not count as corroboration.</div>"]
    if loaded:
        b.append(f"<div class='note'>THREAT log loaded: {meta['alerts']:,} alerts, "
                 f"{meta['linked']:,} tied to a TRAFFIC session, {meta['unmapped']:,} "
                 "outside these categories.</div>")
    else:
        b.append("<div class='note'>No THREAT log loaded. THREAT columns are unknown, "
                 "not zero.</div>")
    b.append(charts.kpis(K, R))
    b.append(charts.filter_bar(K))
    b.append(charts.plots(K, R))
    b.append("<h2>Coverage</h2><table><tr><th>Attack category</th><th>Corroborated</th>"
             "<th>Threat only</th><th>Traffic only</th></tr>")
    for c in K["categories"]:
        n = collections.Counter(f["status"] for f in found if f["category"] == c["key"])
        corr, thr, trf = n["corroborated"], n["threat only"], n["traffic only"]
        if not loaded:
            corr = thr = "not evaluated"
            if c["needs_threat"] or c["key"] == "blended":
                trf = "not evaluated"
        elif c["needs_threat"]:
            trf = "n/a"
        b.append(f"<tr><td><a href='#{c['key']}'>{esc(c['name'])}</a></td>"
                 f"<td>{corr}</td><td>{thr}</td><td>{trf}</td></tr>")
    b.append("</table>")

    def cell(items):
        return "<br>".join(esc(x) for x in items[:4]) or "<span class='meta'>none</span>"

    def when(t):
        return datetime.datetime.fromtimestamp(
            t, datetime.timezone.utc).strftime("%m-%d %H:%M:%S")

    for c in K["categories"]:
        rows = [f for f in found if f["category"] == c["key"]]
        b.append(f"<h2 id='{c['key']}'>{esc(c['name'])}</h2>")
        if not rows:
            b.append("<p class='meta'>No findings at current thresholds.</p>")
            continue
        b.append("<table><tr><th>Source</th><th>Window (log time)</th><th>Status</th>"
                 "<th>TRAFFIC signal</th><th>THREAT signal</th><th>ACC-style context</th></tr>")
        for f in rows[:50]:
            colour = "red" if f["status"] == "corroborated" else "org"
            threat = cell(f["threat"]) if loaded else "<span class='meta'>not loaded</span>"
            if f["alerts"]:
                threat += (f"<div class='meta'>{f['linked']}/{f['alerts']} alerts "
                           "session-linked</div>")
            b.append(f"<tr {charts.tags(f['category'], f['status'], f['src'])}>"
                     f"<td><a class='mono' href='/events?src={urllib.parse.quote(f['src'])}'>"
                     f"{esc(f['src'])}</a></td>"
                     f"<td class='meta'>{when(f['first'])}<br>{when(f['last'])}</td>"
                     f"<td><span class='tag {colour}'>{esc(f['status'])}</span></td>"
                     f"<td>{cell(f['traffic'])}</td><td>{threat}</td>"
                     f"<td class='meta'>{esc(f['acc']) or 'none'}</td></tr>")
        b.append("</table>")
        if len(rows) > 50:
            b.append(f"<p class='meta'>showing 50 of {len(rows):,}</p>")
    return layout("Correlation", "".join(b) + charts.interactive(), "correlation")


def page_reports(datadir, R, K=None, files=None):
    if K is None:
        K = load_correlation(datadir)
    if files is None:
        files = sorted(glob.glob(os.path.join(datadir, "weekly-report-*.html")), reverse=True)
    b = [charts.dashboard(K, R) if K else
         "<h1>Reports</h1><p class='meta'>Run tools/pan_correlate.py for the dashboard.</p>",
         "<h2>Weekly reports</h2>"]
    if not files:
        b.append("<p class='meta'>none yet — run tools/pan_report.py</p>")
    else:
        b.append("<table><tr><th>Report</th><th>Size</th></tr>")
        for f in files:
            name = os.path.basename(f)
            b.append(f"<tr><td><a href='/reports/{esc(name)}'>{esc(name)}</a></td>"
                     f"<td>{os.path.getsize(f)//1024} KB</td></tr>")
        b.append("</table>")
    cr = os.path.join(datadir, "CLASSIFICATION-REPORT.md")
    if os.path.exists(cr):
        b.append("<h2>ML classification</h2><table><tr><th>Report</th><th>Size</th></tr>"
                 "<tr><td><a href='/classification-report'>CLASSIFICATION-REPORT.md</a></td>"
                 f"<td>{os.path.getsize(cr)//1024} KB</td></tr></table>")
    return layout("Reports", "".join(b) + charts.interactive(), "reports")


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128


class App:
    def __init__(self, datadir, auth=None):
        self.data = Data(datadir)
        self.dir = datadir
        self.auth = auth


def make_handler(app):
    class H(BaseHTTPRequestHandler):
        server_version = "velma/1.0"
        protocol_version = "HTTP/1.1"
        timeout = 30

        def log_message(self, fmt, *args):
            pass

        def authorized(self):
            if not app.auth:
                return True
            h = self.headers.get("Authorization", "")
            if not h.startswith("Basic "):
                return False
            try:
                user, pw = base64.b64decode(h[6:]).decode().split(":", 1)
            except Exception:
                return False
            return (hmac.compare_digest(user, app.auth[0])
                    and hmac.compare_digest(pw, app.auth[1]))

        def deny(self):
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="Velma"')
            self.send_header("Content-Length", "0")
            self.end_headers()

        def _compress(self, raw):
            """Gzip large text payloads when the browser advertises support."""
            if (len(raw) >= 1024 and
                    "gzip" in (self.headers.get("Accept-Encoding") or "").lower()):
                return gzip.compress(raw, compresslevel=6), True
            return raw, False

        def _send_payload(self, code, raw, ctype, headers=()):
            raw, compressed = self._compress(raw)
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            if compressed:
                self.send_header("Content-Encoding", "gzip")
                self.send_header("Vary", "Accept-Encoding")
            for key, value in headers:
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def send_html(self, code, body):
            self._send_payload(code, body.encode(), "text/html; charset=utf-8",
                               [("X-Content-Type-Options", "nosniff")])

        def send_json(self, obj):
            self._send_payload(200, json.dumps(obj).encode(), "application/json")

        def proxy_grafana(self):
            body = None
            length = int(self.headers.get("Content-Length") or 0)
            if length:
                body = self.rfile.read(length)
            hdrs = {}
            for k, v in self.headers.items():
                if k.lower() in ("host", "connection", "keep-alive",
                                 "proxy-connection", "transfer-encoding",
                                 "content-length", "accept-encoding"):
                    continue
                hdrs[k] = v
            hdrs["Host"] = self.headers.get("Host", "127.0.0.1:8080")
            hdrs["Accept-Encoding"] = "identity"
            conn = http.client.HTTPConnection("127.0.0.1", 3000, timeout=60)
            try:
                conn.request(self.command, self.path, body=body, headers=hdrs)
                r = conn.getresponse()
                data = r.read()
                status, reason = r.status, r.reason
                headers = r.getheaders()
            except Exception as e:
                self.send_html(502, layout("Proxy error",
                                           f"<h1>Grafana unavailable</h1><p>{esc(e)}</p>"))
                return
            finally:
                conn.close()
            self.send_response(status, reason)
            for k, v in headers:
                if k.lower() in ("transfer-encoding", "connection", "keep-alive",
                                 "content-length", "content-encoding"):
                    continue
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        def do_GET(self):
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path.rstrip("/") or "/"
            if path == "/grafana" or path.startswith("/grafana/"):
                self.proxy_grafana()
                return
            if path != "/healthz" and not self.authorized():
                self.deny()
                return
            try:
                R, M = app.data.load()
                C = app.data.load_classification()
            except Exception as e:
                self.send_html(503, layout("Error", f"<h1>Data unavailable</h1><p>{esc(e)}</p>"))
                return

            if path == "/":
                self.send_html(200, layout("Dashboard", ui.home(R, load_correlation(app.dir)),
                                            "home"))
            elif path == "/overview":
                self.send_html(200, page_overview(R, M, app.data.stats(), C))
            elif path == "/overview":
                self.send_html(200, page_traffic(R, app.data.stats()))
            elif path == "/overview":
                self.send_html(200, page_timeline(R, app.data.stats()))
            elif path == "/investigate":
                self.send_html(200, page_hunt_index(app.data.load_behavior(), app.data.load_events()))
            elif path.startswith("/investigate/"):
                tip = urllib.parse.unquote(path[len("/investigate/"):])
                page = page_investigate(R, app.data.load_behavior(),
                                        app.data.load_events(), tip, C)
                self.send_html(200, with_source_header(app, R, page, tip, "investigate"))
            elif path == "/sources":
                self.send_html(200, page_sources(R))
            elif path.startswith("/investigate/"):
                ip = urllib.parse.unquote(path[len("/investigate/"):])
                qs = urllib.parse.parse_qs(parsed.query)
                page = page_source(R, app.data.load_events(), ip, qs, C)
                self.send_html(200, with_source_header(app, R, page, ip, "source"))
            elif path == "/campaigns":
                self.send_html(200, page_campaigns(R))
            elif path == "/matrix":
                self.send_html(200, page_matrix(R))
            elif path == "/investigate":
                self.send_html(200, page_behavior(app.data.load_behavior()))
            elif path.startswith("/investigate/"):
                ip = urllib.parse.unquote(path[len("/investigate/"):])
                page = page_case(app.data.load_behavior(), ip, C)
                self.send_html(200, with_source_header(app, R, page, ip, "case"))
            elif path == "/events":
                qs = urllib.parse.parse_qs(parsed.query)
                self.send_html(200, page_events(R, app.data.load_events(), qs,
                                                app.data.stats()))
            elif path == "/events.csv":
                qs = urllib.parse.parse_qs(parsed.query)
                body = events_csv(app.data.load_events(), qs).encode()
                self._send_payload(200, body, "text/csv; charset=utf-8",
                                   [("Content-Disposition",
                                     "attachment; filename=events.csv")])
            elif path == "/classification":
                qs = urllib.parse.parse_qs(parsed.query)
                self.send_html(200, page_classification(C, qs))
            elif path == "/classification.csv":
                qs = urllib.parse.parse_qs(parsed.query)
                body = classification_csv(C, qs) if C else b""
                self._send_payload(200, body, "text/csv; charset=utf-8",
                                   [("Content-Disposition",
                                     "attachment; filename=classification.csv")])
            elif path == "/classification-report":
                fp = os.path.join(app.dir, "CLASSIFICATION-REPORT.md")
                if not os.path.exists(fp):
                    self.send_html(404, layout("404", "<h1>Report not found</h1>"))
                else:
                    body = open(fp, encoding="utf-8").read().encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
            elif path == "/models":
                self.send_html(200, page_ml(M, app.data.load_behavior()))
            elif path == "/trends":
                self.send_html(200, layout("Trends", velma_trends.page(
                    load_correlation(app.dir)), "trends"))
            elif path == "/correlation":
                self.send_html(200, page_correlation(app.dir, R))
            elif path == "/investigate" or path.startswith("/investigate/"):
                try:
                    with open(os.path.join(app.dir, "story.json")) as fh:
                        S = json.load(fh)
                except (OSError, ValueError):
                    S = None
                ip = urllib.parse.unquote(path[len("/investigate/"):])
                body = velma_story.story(S, ip) if ip else velma_story.index(S)
                if body is None:
                    self.send_html(404, layout("Not found", "<h1>No story for this source</h1>",
                                               "story"))
                else:
                    page = layout("Attack story", body, "story")
                    self.send_html(200, with_source_header(app, R, page, ip, "story") if ip else page)
            elif path == "/models":
                self.send_html(200, layout("Anomalies", refine.models(load_json(app.dir, "models.json")),
                                            "models"))
            elif path == "/reports":
                self.send_html(200, page_reports(app.dir, R))
            elif path in ("/reports/incident", "/reports/findings.csv"):
                K = load_correlation(app.dir)
                if not K:
                    self.send_html(404, layout("404", "<h1>No correlation data</h1>"))
                    return
                is_csv = path.endswith(".csv")
                raw = (findings_csv(K) if is_csv else charts.printable(K, R)).encode()
                name = "velma-findings.csv" if is_csv else "velma-incident-report.html"
                self.send_response(200)
                self.send_header("Content-Type", ("text/csv" if is_csv else "text/html")
                                 + "; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("X-Content-Type-Options", "nosniff")
                if is_csv or "download=1" in parsed.query:
                    self.send_header("Content-Disposition", f"attachment; filename={name}")
                self.end_headers()
                self.wfile.write(raw)
            elif path.startswith("/reports/"):
                name = os.path.basename(path[len("/reports/"):])
                if not re.fullmatch(r"weekly-report-[\w.-]+\.html", name):
                    self.send_html(404, layout("404", "<h1>Not found</h1>"))
                    return
                fp = os.path.join(app.dir, name)
                if not os.path.exists(fp):
                    self.send_html(404, layout("404", "<h1>Not found</h1>"))
                    return
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(os.path.getsize(fp)))
                self.end_headers()
                with open(fp, "rb") as fh:
                    self.wfile.write(fh.read())
            elif path == "/api/grafana/sources":
                self.send_json([{
                    "src": d["src"], "country": d["country"],
                    "class": d["label"], "risk": d["risk"],
                    "sessions": d["sessions"], "bytes": d["bytes"],
                    "ports": d["uniq_dports"], "entropy": d["port_entropy"],
                    "rate_60s": d["max_rate_60s"],
                    "minutes": d["duration_min"],
                    "first_seen": d["first_seen"], "last_seen": d["last_seen"],
                    "flags": ", ".join(d["flags"]),
                    "top_port": d["top_port"],
                    "chain": " > ".join(c["stage"] for c in d["chain"]),
                } for d in R["dossiers"]])
            elif path == "/api/grafana/coordinated":
                self.send_json([{
                    "port": c["dport"], "service": c["service"],
                    "interval_s": c["interval_band_s"],
                    "sources": c["sources"],
                    "examples": ", ".join(c["examples"]),
                } for c in R["coordinated"]])
            elif path == "/api/grafana/source":
                qs = urllib.parse.parse_qs(parsed.query)
                ip = (qs.get("src") or [""])[0]
                d = next((x for x in R["dossiers"] if x["src"] == ip), None)
                if not d:
                    self.send_json([])
                else:
                    self.send_json([{
                        "src": d["src"], "country": d["country"],
                        "class": d["label"], "risk": d["risk"],
                        "sessions": d["sessions"],
                        "bytes_mb": round(d["bytes"] / 1e6, 2),
                        "ports": d["uniq_dports"], "entropy": d["port_entropy"],
                        "rate_60s": d["max_rate_60s"],
                        "minutes": d["duration_min"],
                        "first_seen": d["first_seen"],
                        "last_seen": d["last_seen"],
                        "flags": ", ".join(d["flags"]),
                        "chain": " > ".join(c["stage"] for c in d["chain"]),
                        "top_port": f"{d['top_port']} ({d['top_port_service']})",
                        "beacons": len(d["beacons"]),
                    }])
            elif path == "/api/grafana/source-ports":
                qs = urllib.parse.parse_qs(parsed.query)
                ip = (qs.get("src") or [""])[0]
                d = next((x for x in R["dossiers"] if x["src"] == ip), None)
                self.send_json([{"port": p, "service": SERVICE.get(p, ""),
                                 "sessions": n}
                                for p, n in (d["top_ports"] if d else [])])
            elif path == "/api/grafana/source-apps":
                qs = urllib.parse.parse_qs(parsed.query)
                ip = (qs.get("src") or [""])[0]
                d = next((x for x in R["dossiers"] if x["src"] == ip), None)
                self.send_json([{"app": a, "sessions": n}
                                for a, n in (d["top_apps"] if d else [])])
            elif path == "/api/grafana/source-end":
                qs = urllib.parse.parse_qs(parsed.query)
                ip = (qs.get("src") or [""])[0]
                d = next((x for x in R["dossiers"] if x["src"] == ip), None)
                self.send_json([{"reason": k, "count": v}
                                for k, v in (d["end_reasons"].items() if d else [])])
            elif path == "/api/grafana/source-chain":
                qs = urllib.parse.parse_qs(parsed.query)
                ip = (qs.get("src") or [""])[0]
                d = next((x for x in R["dossiers"] if x["src"] == ip), None)
                self.send_json(d["chain"] if d else [])
            elif path == "/api/grafana/source-beacons":
                qs = urllib.parse.parse_qs(parsed.query)
                ip = (qs.get("src") or [""])[0]
                d = next((x for x in R["dossiers"] if x["src"] == ip), None)
                self.send_json([{"dst": b["dst"], "dport": b["dport"],
                                 "events": b["n"], "mean_s": b["mean_s"],
                                 "cv": b["cv"]}
                                for b in (d["beacons"] if d else [])])
            elif path == "/api/grafana/events":
                qs = urllib.parse.parse_qs(parsed.query)
                ip = (qs.get("src") or [""])[0]
                try:
                    limit = min(int((qs.get("limit") or ["1000"])[0]), 5000)
                except ValueError:
                    limit = 1000
                ev = app.data.load_events().get(ip, [])[:limit]
                self.send_json([{
                    "time": datetime.datetime.fromtimestamp(e[0]).astimezone().isoformat(),
                    "dst": e[1], "dport": e[2], "sport": e[3], "proto": e[4],
                    "app": e[5], "action": e[6], "bytes": e[7],
                    "elapsed": e[8], "end": e[9], "rule": e[10],
                } for e in ev])
            elif path == "/api/grafana/meta":
                counts = collections.Counter(d["label"] for d in R["dossiers"])
                self.send_json([{
                    "sessions": R["meta"]["sessions"],
                    "sources": len(R["dossiers"]),
                    "flagged": sum(v for k, v in counts.items() if k != "background"),
                    "scanners": counts.get("port_scan", 0),
                    "cred_attacks": counts.get("credential_attack", 0),
                    "start": R["meta"]["start"],
                    "end": R["meta"]["end"],
                }])
            elif path == "/api/grafana/timeline":
                out = []
                for minute, n in R["meta"].get("timeline", []):
                    try:
                        t = datetime.datetime.strptime(minute, "%Y-%m-%d %H:%M")
                        iso = t.astimezone().isoformat()
                    except Exception:
                        continue
                    out.append({"time": iso, "sessions": n})
                self.send_json(out)
            elif path == "/api/grafana/top-sources":
                out = [{"src": d["src"], "sessions": d["sessions"],
                        "risk": d["risk"], "ports": d["uniq_dports"],
                        "bytes": d["bytes"], "class": d["label"]}
                       for d in sorted(R["dossiers"], key=lambda x: -x["sessions"])[:20]]
                self.send_json(out)
            elif path == "/api/grafana/classes":
                counts = collections.Counter(d["label"] for d in R["dossiers"])
                self.send_json([{"class": k, "count": v}
                                for k, v in counts.most_common()])
            elif path == "/api/grafana/risk":
                self.send_json([{"src": d["src"], "risk": d["risk"],
                                 "sessions": d["sessions"],
                                 "class": d["label"]}
                                for d in R["dossiers"][:40]])
            elif path == "/api/grafana/ports":
                agg = collections.Counter()
                for d in R["dossiers"]:
                    for p, n in d["top_ports"]:
                        agg[p] += n
                self.send_json([{"port": p, "service": SERVICE.get(p, ""),
                                 "sessions": n}
                                for p, n in agg.most_common(25)])
            elif path == "/api/grafana/campaigns":
                self.send_json(R["campaigns"])
            elif path == "/api/grafana/series":
                qs = urllib.parse.parse_qs(parsed.query)
                ip = (qs.get("src") or [""])[0]
                d = next((x for x in R["dossiers"] if x["src"] == ip), None)
                if not d:
                    self.send_json([])
                else:
                    base = datetime.datetime.fromisoformat(d["first_seen"])
                    self.send_json([
                        {"time": (base + datetime.timedelta(minutes=i)).astimezone().isoformat(),
                         "sessions": n} for i, n in d.get("series", [])])
            elif path == "/api/summary":
                self.send_json({"meta": R["meta"],
                                "campaigns": R["campaigns"],
                                "coordinated": R["coordinated"]})
            elif path == "/api/sources":
                self.send_json([{k: d[k] for k in
                                 ("src", "country", "label", "risk", "sessions",
                                  "uniq_dports", "flags", "first_seen")}
                                for d in R["dossiers"]])
            elif path.startswith("/api/source/"):
                ip = urllib.parse.unquote(path[len("/api/source/"):])
                d = next((x for x in R["dossiers"] if x["src"] == ip), None)
                if d:
                    self.send_json(d)
                else:
                    self.send_json({"error": "not found"})
            elif path == "/healthz":
                self.send_json({"ok": True})
            else:
                self.send_html(404, layout("404", "<h1>Not found</h1>"))

        def do_POST(self):
            path = urllib.parse.urlparse(self.path).path
            if path == "/grafana" or path.startswith("/grafana/"):
                # Grafana POSTs must not bypass the Velma login.
                if not self.authorized():
                    self.deny()
                    return
                self.proxy_grafana()
            else:
                self.send_error(405)

    return H


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="analysis")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--auth", default=os.environ.get("VELMA_AUTH") or os.environ.get("CSOC_AUTH", ""),
                    help="user:password for HTTP basic auth (env VELMA_AUTH)")
    args = ap.parse_args()

    auth = None
    if args.auth:
        if ":" not in args.auth:
            raise SystemExit("--auth must be user:password")
        auth = tuple(args.auth.split(":", 1))

    app = App(args.data, auth)
    app.data.load()
    srv = Server((args.host, args.port), make_handler(app))
    print(f"Velma console on http://{args.host}:{args.port} "
          f"(auth {'on' if auth else 'OFF'})", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()



CASE_JS = r"""
<script>
(function(){
  var nav=document.querySelector('.srcnav');
  var links=nav ? [].slice.call(nav.querySelectorAll('a[href^="#"]')) : [];
  var sections=links.map(function(a){
    try{ return document.querySelector(a.getAttribute('href')); }catch(e){ return null; }
  }).filter(Boolean);
  function spy(){
    if(!sections.length) return;
    var y=window.scrollY+110, best=0;
    sections.forEach(function(sec,i){ if(sec.offsetTop<=y) best=i; });
    links.forEach(function(a,i){ a.classList.toggle('on', i===best); });
  }
  var raf=null;
  window.addEventListener('scroll', function(){
    if(raf) return;
    raf=requestAnimationFrame(function(){ raf=null; spy(); });
  }, {passive:true});
  spy();

  var btn=document.getElementById('copyip');
  if(btn){
    btn.addEventListener('click', function(){
      var text=btn.dataset.ip||'';
      var done=function(){
        var old=btn.textContent; btn.textContent='copied';
        setTimeout(function(){ btn.textContent=old; },1200);
      };
      if(navigator.clipboard && navigator.clipboard.writeText){
        navigator.clipboard.writeText(text).then(done, done);
      } else {
        var t=document.createElement('textarea'); t.value=text;
        document.body.appendChild(t); t.select();
        try{ document.execCommand('copy'); }catch(e){}
        t.remove(); done();
      }
    });
  }

  var next=document.querySelector('.casenext .next');
  var prev=document.querySelector('.casenext .prev');
  document.addEventListener('keydown', function(e){
    var t=e.target||{};
    if(/^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName||'') || t.isContentEditable ||
       e.metaKey || e.ctrlKey || e.altKey) return;
    if(e.key==='j' && next){ location.href=next.href; }
    if(e.key==='k' && prev){ location.href=prev.href; }
  });
})();
</script>
"""
