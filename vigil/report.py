"""Single-file HTML report. Charts load Apache ECharts from a CDN; tables work without it."""

from __future__ import annotations

import html
import json
from collections import Counter

from .evaluate import Evaluation
from .mitre import KILL_CHAIN, tactic, technique_name
from .pipeline import Result, timing

ECHARTS = "https://cdn.jsdelivr.net/npm/echarts@5.5.1/dist/echarts.min.js"
SEV = {"Critical": "#ef4444", "High": "#f97316", "Medium": "#eab308", "Low": "#3b82f6", "Info": "#6b7280",
       "None": "#6b7280"}
SEV_ORDER = ["Critical", "High", "Medium", "Low", "Info"]
SOURCES = {"auth": "syslog (sshd)", "windows": "Windows Security JSONL", "web": "web access log",
           "firewall": "firewall CSV"}

CSS = """
:root{--bg:#0b0f19;--card:#111827;--line:#1f2937;--line2:#273244;--tx:#e5e7eb;--mut:#9ca3af;--dim:#6b7280;--acc:#60a5fa}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--tx);font:13px/1.5 Inter,"Segoe UI",system-ui,-apple-system,sans-serif}
.m,pre,code{font-family:"JetBrains Mono","Cascadia Mono",Consolas,ui-monospace,monospace;font-size:12px}
header{padding:16px 24px 0;border-bottom:1px solid var(--line);background:#0d1220}
.brand{display:flex;align-items:baseline;gap:12px;flex-wrap:wrap}
.brand b{font-size:18px;letter-spacing:.02em}.brand .src{color:var(--mut);font-size:12px}
.tabs{display:flex;gap:2px;margin-top:12px;overflow-x:auto}
.tab{background:none;border:0;border-bottom:2px solid transparent;color:var(--mut);padding:9px 14px;font:500 13px inherit;cursor:pointer;white-space:nowrap}
.tab:hover{color:var(--tx)}.tab[aria-selected=true]{color:var(--tx);border-bottom-color:var(--acc)}
.tab .ct{display:inline-block;margin-left:6px;padding:0 7px;border-radius:6px;background:var(--line);color:var(--mut);font-size:11px}
main{padding:18px 24px 40px;max-width:1320px}
.kpis{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:18px}
.kpi{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:12px 16px}
.kpi .l{color:var(--mut);font-size:11px;text-transform:uppercase;letter-spacing:.06em}
.kpi .v{font-size:26px;font-weight:600;margin-top:2px}.kpi .s{color:var(--dim);font-size:12px}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;margin-bottom:14px}
.card>.h{display:flex;justify-content:space-between;align-items:baseline;gap:12px;padding:10px 14px;border-bottom:1px solid var(--line)}
.card>.h b{font-size:13px}.card>.h span{color:var(--mut);font-size:12px}
.card>.b{padding:12px 14px}.card>.b.flush{padding:0}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:14px}
.chart{height:270px;color:var(--dim);display:flex;align-items:center;justify-content:center;font-size:12px}
table{width:100%;border-collapse:collapse}
th{text-align:left;font-weight:500;color:var(--mut);font-size:11px;text-transform:uppercase;letter-spacing:.05em;padding:8px 10px;border-bottom:1px solid var(--line);white-space:nowrap}
td{padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}
tr:last-child td{border-bottom:0}tbody tr:hover td{background:#141d2e}
td.r,th.r{text-align:right}.nw{white-space:nowrap}
tfoot td{color:var(--mut);border-top:1px solid var(--line2)}
.sev{display:inline-block;padding:2px 8px;border-radius:6px;font-size:11px;font-weight:600;line-height:16px}
.score{display:inline-block;min-width:36px;text-align:center;padding:2px 8px;border-radius:6px;font-size:12px;font-weight:600;background:var(--line)}
.chip{display:inline-block;padding:1px 8px;margin:0 4px 4px 0;border-radius:6px;background:#172033;border:1px solid var(--line2);color:#cbd5e1;font-size:11.5px}
.kc{display:flex;flex-wrap:wrap;gap:4px;margin-top:8px}
.kc span{padding:2px 8px;border-radius:6px;font-size:11px;border:1px solid var(--line2);color:var(--dim)}
.kc span.on{background:#1e3a5f;border-color:#2b5c94;color:#dbeafe}
.inc .h{align-items:center}.inc .id{font-weight:600;font-size:14px}
.ev{color:#cbd5e1}.ti{color:#fca5a5;font-size:12px;margin-top:2px}.mut{color:var(--mut)}.dim{color:var(--dim)}
details summary{cursor:pointer;color:var(--acc);font-size:12px;margin-top:4px}
pre{background:#0a0e17;border:1px solid var(--line);border-radius:6px;padding:8px 10px;margin:6px 0 0;overflow-x:auto;color:#cbd5e1}
.ok{color:#4ade80}.no{color:#f87171}
.note{color:var(--mut);font-size:12px;margin:10px 0 0}
.infonote{color:var(--dim);font-size:12px;border-top:1px solid var(--line);margin-top:6px;padding-top:9px}
footer{color:var(--dim);font-size:12px;padding:0 24px 24px}
@media(max-width:900px){.kpis{grid-template-columns:repeat(2,1fr)}.grid2{grid-template-columns:1fr}}
"""

JS = """
const D = JSON.parse(document.getElementById('vigil-data').textContent);
const SEV = D.sev;
const charts = {};
function tabTo(id){
  document.querySelectorAll('.tab').forEach(t=>t.setAttribute('aria-selected', t.dataset.t===id));
  document.querySelectorAll('section[data-t]').forEach(s=>s.hidden = s.dataset.t!==id);
  if (window.echarts) { initCharts(id); Object.values(charts).forEach(c=>c.resize()); }
  history.replaceState(null,'','#'+id);
}
document.querySelectorAll('.tab').forEach(t=>t.addEventListener('click',()=>tabTo(t.dataset.t)));
const base = {backgroundColor:'transparent', textStyle:{color:'#9ca3af', fontFamily:'Inter,Segoe UI,sans-serif'},
  tooltip:{backgroundColor:'#0b0f19', borderColor:'#273244', textStyle:{color:'#e5e7eb', fontSize:12}}};
const axis = {axisLine:{lineStyle:{color:'#273244'}}, splitLine:{lineStyle:{color:'#1f2937'}}, axisLabel:{color:'#9ca3af'}};
function fmt(ms){ const d=new Date(ms); return d.toISOString().replace('T',' ').slice(0,19)+' UTC'; }
function make(el, opt){ const c = echarts.init(document.getElementById(el)); c.setOption(Object.assign({}, base, opt)); charts[el]=c; }
function initCharts(tab){
  if (tab==='overview' && !charts.sevChart){
    make('sevChart', {grid:{left:10,right:30,top:10,bottom:30,containLabel:true},
      xAxis:Object.assign({type:'value', minInterval:1}, axis), yAxis:Object.assign({type:'category', data:D.sevCounts.map(s=>s[0]).reverse()}, axis),
      tooltip:Object.assign({}, base.tooltip, {trigger:'axis'}),
      series:[{type:'bar', barWidth:16, data:D.sevCounts.map(s=>({value:s[1], itemStyle:{color:SEV[s[0]], borderRadius:[0,4,4,0]}})).reverse()}]});
    make('srcChart', {grid:{left:10,right:40,top:10,bottom:30,containLabel:true},
      xAxis:Object.assign({type:'value'}, axis), yAxis:Object.assign({type:'category', data:D.sources.map(s=>s[0]).reverse()}, axis),
      tooltip:Object.assign({}, base.tooltip, {trigger:'axis'}),
      series:[{type:'bar', barWidth:16, itemStyle:{color:'#60a5fa', borderRadius:[0,4,4,0]}, data:D.sources.map(s=>s[1]).reverse()}]});
  }
  if (tab==='rules' && !charts.ruleChart){
    make('ruleChart', {grid:{left:10,right:60,top:10,bottom:30,containLabel:true},
      xAxis:Object.assign({type:'value', name:'events', nameTextStyle:{color:'#6b7280'}}, axis),
      yAxis:Object.assign({type:'category', data:D.rules.map(r=>r.id).reverse()}, axis),
      tooltip:Object.assign({}, base.tooltip, {trigger:'axis', formatter:p=>{const r=D.rules[D.rules.length-1-p[0].dataIndex];
        return `<b>${r.id}</b><br>${r.name}<br>${r.events} events in ${r.alerts} alert(s)<br>${r.pct}% of ${D.totalAlertEvents} alert events`;}}),
      series:[{type:'bar', barWidth:14, label:{show:true, position:'right', color:'#9ca3af', formatter:p=>D.rules[D.rules.length-1-p.dataIndex].pct+'%'},
        data:D.rules.map(r=>({value:r.events, itemStyle:{color:SEV[r.sev], borderRadius:[0,4,4,0]}})).reverse()}]});
  }
  if (tab==='timeline' && !charts.tlChart){
    const cats = D.timelineRules;
    const series = D.sevOrder.map(sev=>({name:sev, type:'scatter', itemStyle:{color:SEV[sev], opacity:sev==='Info'?0.55:0.9},
      symbolSize:d=>d[4], data:D.points.filter(p=>p.sev===sev).map(p=>[p.t, p.rule, p.last, p.count, p.size, p])}));
    make('tlChart', {legend:{top:0, textStyle:{color:'#9ca3af'}, data:D.sevOrder},
      grid:{left:24,right:48,top:36,bottom:78,containLabel:true},
      xAxis:Object.assign({type:'time', min:D.t0 - 6*3600e3, max:D.t1 + 6*3600e3}, axis),
      yAxis:Object.assign({type:'category', data:cats, splitLine:{show:true, lineStyle:{color:'#1f2937'}}}, axis),
      dataZoom:[{type:'inside', xAxisIndex:0, filterMode:'filter'}, {type:'slider', xAxisIndex:0, height:22, bottom:16, left:150, right:56,
        borderColor:'#273244', fillerColor:'rgba(96,165,250,.15)', textStyle:{color:'#9ca3af'}}],
      tooltip:Object.assign({}, base.tooltip, {trigger:'item', formatter:p=>{const a=p.data[5];
        return `<b>${a.name}</b> <span style="color:${SEV[a.sev]}">${a.sev}</span><br>${a.rule}${a.inc?' &middot; INC-'+String(a.inc).padStart(3,'0'):''}<br>`+
        `first ${fmt(a.t)}<br>last&nbsp; ${fmt(a.last)}<br>${a.count} events &middot; score ${a.score}<br>${a.who||''}`;}}),
      series});
  }
}
window.addEventListener('resize',()=>Object.values(charts).forEach(c=>c.resize()));
const start = (location.hash||'').slice(1);
tabTo(document.querySelector(`.tab[data-t="${start}"]`) ? start : 'overview');
"""


def esc(x) -> str:
    return html.escape(str(x))


def sev(label: str) -> str:
    c = SEV.get(label, SEV["None"])
    return f"<span class='sev' style='background:{c}22;color:{c};border:1px solid {c}55'>{esc(label)}</span>"


def score(v: float, label: str) -> str:
    c = SEV.get(label, SEV["None"])
    return f"<span class='score' style='color:{c}'>{v:.0f}</span>"


def card(title: str, body: str, note: str = "", flush: bool = False, cls: str = "") -> str:
    return (f"<div class='card {cls}'><div class='h'><b>{title}</b><span>{note}</span></div>"
            f"<div class='b{' flush' if flush else ''}'>{body}</div></div>")


def who(a) -> str:
    parts = [p for p in (a.src_ip, a.user) if p]
    return " / ".join(parts)


def rule_rows(alerts):
    groups: dict[str, list] = {}
    for a in alerts:
        groups.setdefault(a.rule_id, []).append(a)
    total = sum(a.count for a in alerts) or 1
    rows = []
    for rid, al in sorted(groups.items(), key=lambda kv: (-max(a.score for a in kv[1]), -sum(a.count for a in kv[1]))):
        worst = max(al, key=lambda a: a.score)
        ev = sum(a.count for a in al)
        rows.append({"id": rid, "name": worst.name, "sev": worst.label, "alerts": len(al), "events": ev,
                     "pct": round(100 * ev / total, 1), "last": max(a.last_ts for a in al)})
    return rows, total


def incident_html(res: Result, inc) -> str:
    kc = "".join(f"<span class='{'on' if s in inc.stages else ''}'>{esc(s)}</span>" for s in KILL_CHAIN)
    chips = "".join(f"<span class='chip m'>{esc(e)}</span>" for e in inc.entities)
    rows = []
    for a in inc.alerts:
        raw = "\n".join(esc(res.events[s].raw) for s in a.evidence[:6])
        shown = min(6, len(a.evidence))
        ti = f"<div class='ti m'>{esc(a.intel)}</div>" if a.intel else ""
        rows.append(
            f"<tr><td>{sev(a.label)}</td><td class='r m'>{a.count}</td><td class='m nw'>{a.first_ts:%m-%d %H:%M:%S}</td>"
            f"<td class='m nw'>{esc(a.rule_id)}</td><td class='m'>{esc(who(a)) or '-'}</td>"
            f"<td><div class='ev'>{esc(a.description)}</div>{ti}"
            f"<details><summary>raw events ({shown} of {a.count})</summary><pre>{raw}</pre></details></td>"
            f"<td class='m nw'>{'<br>'.join(a.mitre)}</td><td class='r'>{score(a.score, a.label)}</td></tr>")
    worst = max(inc.alerts, key=lambda a: a.score).label
    head = (f"<span class='id m'>INC-{inc.id:03d}</span>"
            f"<span>{inc.start:%Y-%m-%d %H:%M} to {inc.end:%H:%M} UTC &middot; {len(inc.alerts)} alert"
            f"{'s' if len(inc.alerts) != 1 else ''} &middot; score {score(inc.score, 'Critical' if inc.score >= 90 else worst)}</span>")
    body = (f"<div style='padding:10px 14px'>{chips}<div class='kc'>{kc}</div></div>"
            "<table><thead><tr><th>Sev</th><th class='r'>Events</th><th>First seen</th><th>Rule</th><th>Src / user</th>"
            "<th>Evidence</th><th>ATT&amp;CK</th><th class='r'>Score</th></tr></thead><tbody>"
            + "".join(rows) + "</tbody></table>")
    return f"<div class='card inc'><div class='h'>{head}</div><div class='b flush'>{body}</div></div>"


def evaluation_html(ev: Evaluation, n_info: int) -> str:
    det = ev.by_detector
    k = (f"<div class='kpis'>"
         f"<div class='kpi'><div class='l'>Precision</div><div class='v'>{100 * ev.precision:.1f}%</div>"
         f"<div class='s'>{ev.true_positives} of {ev.true_positives + len(ev.false_positives)} alerts match an attack</div></div>"
         f"<div class='kpi'><div class='l'>Recall</div><div class='v'>{100 * ev.recall:.0f}%</div>"
         f"<div class='s'>{sum(a.detected for a in ev.attacks)} of {len(ev.attacks)} attacks detected</div></div>"
         f"<div class='kpi'><div class='l'>F1</div><div class='v'>{ev.f1:.3f}</div><div class='s'>&nbsp;</div></div>"
         f"<div class='kpi'><div class='l'>By detector (TP / FP)</div><div class='v m' style='font-size:18px;margin-top:8px'>"
         f"rule {det['rule']['tp']}/{det['rule']['fp']} &middot; anomaly {det['anomaly']['tp']}/{det['anomaly']['fp']}</div></div></div>")
    rows = "".join(
        f"<tr><td class='m'>{a.id}</td><td>{esc(a.description)}</td><td class='m'>{', '.join(a.techniques)}</td>"
        f"<td class='{'ok' if a.detected else 'no'}'>{'detected' if a.detected else 'missed'}</td>"
        f"<td class='m'>{', '.join(a.caught_by) or '-'}</td>"
        f"<td class='r m'>{'-' if a.latency_s is None else f'{a.latency_s:.0f}s'}</td></tr>" for a in ev.attacks)
    fps = "".join(f"<li><span class='m'>{esc(f.rule_id)}</span> {f.first_ts:%Y-%m-%d %H:%M}: {esc(f.description)}</li>"
                  for f in ev.false_positives) or "<li>none</li>"
    table = ("<table><thead><tr><th>ID</th><th>Attack</th><th>Techniques</th><th>Result</th><th>Caught by</th>"
             f"<th class='r'>Time to detect</th></tr></thead><tbody>{rows}</tbody></table>")
    return (k + card("Ground truth", table, f"{len(ev.attacks)} labeled attacks from vigil simulate", flush=True)
            + card("False positives", f"<ul style='margin:0;padding-left:18px'>{fps}</ul>")
            + f"<p class='note'>Precision and recall cover the {ev.true_positives + len(ev.false_positives)} active "
              f"alerts; the {n_info} informational alerts aren't scored. Simulated data only, not a measure of "
              f"real-world accuracy.</p>")


def render(res: Result, ev: Evaluation | None = None) -> str:
    alerts, info = res.alerts, res.info
    events = res.events
    t0, t1 = events[0].ts, events[-1].ts
    in_inc = sum(len(i.alerts) for i in res.incidents)
    labels = Counter(a.label for a in alerts)
    rules, total_ev = rule_rows(alerts)
    proc = timing(res)
    proc_s, proc_rate = proc.split(" ", 1)
    src_line = " + ".join(SOURCES.get(k, k) for k in sorted(res.stats.parsed))
    # only logs written by `vigil simulate` have meta.json; don't label real logs as simulated
    meta_file = res.log_dir / "meta.json"
    seed = json.loads(meta_file.read_text(encoding="utf-8")).get("seed") if meta_file.exists() else None
    sim_tag = " (simulated)" if meta_file.exists() else ""
    footer = f"Vigil &middot; logs from vigil simulate, seed {seed}" if meta_file.exists() else "Vigil"

    def size(n):
        return round(min(34, 7 + 4 * (n ** 0.5) ** 0.75), 1)

    pts = [{"t": int(a.first_ts.timestamp() * 1000), "last": int(a.last_ts.timestamp() * 1000), "rule": a.rule_id,
            "name": a.name, "sev": a.label, "count": a.count, "score": round(a.score), "size": size(a.count),
            "who": who(a), "inc": a.incident} for a in alerts + info]
    def first_seen(rule):
        return min(p["t"] for p in pts if p["rule"] == rule)
    # category axis is bottom-up: informational rules first so they sit at the bottom
    info_rules = sorted({a.rule_id for a in info}, key=first_seen, reverse=True)
    act_rules = sorted({a.rule_id for a in alerts}, key=first_seen, reverse=True)
    tl_rules = info_rules + act_rules
    data = {"sev": SEV, "sevOrder": SEV_ORDER, "t0": int(t0.timestamp() * 1000), "t1": int(t1.timestamp() * 1000),
            "sevCounts": [[s, labels.get(s, 0)] for s in SEV_ORDER[:4]],
            "sources": [[SOURCES.get(k, k), v] for k, v in sorted(res.stats.parsed.items(), key=lambda kv: -kv[1])],
            "rules": [{k: v for k, v in r.items() if k != "last"} for r in rules], "totalAlertEvents": total_ev,
            "points": pts, "timelineRules": tl_rules}
    blob = json.dumps(data).replace("</", "<\\/")

    kpis = (f"<div class='kpis'>"
            f"<div class='kpi'><div class='l'>Total events</div><div class='v'>{len(events):,}</div>"
            f"<div class='s'>{len(res.stats.parsed)} log sources, {(t1 - t0).days + 1} days</div></div>"
            f"<div class='kpi'><div class='l'>Active alerts</div><div class='v'>{len(alerts)}</div>"
            f"<div class='s'>{labels.get('Critical', 0)} critical &middot; {labels.get('High', 0)} high &middot; "
            f"+{len(info)} informational</div></div>"
            f"<div class='kpi'><div class='l'>Open incidents</div><div class='v'>{len(res.incidents)}</div>"
            f"<div class='s'>{in_inc} of {len(alerts)} active alerts correlated</div></div>"
            f"<div class='kpi'><div class='l'>Processing time</div><div class='v'>{proc_s}</div>"
            f"<div class='s'>avg {esc(proc_rate.strip('()'))}</div></div></div>")

    loading = "<div class='chart' id='{}'>needs cdn.jsdelivr.net for charts</div>"

    top_inc = "".join(
        f"<tr><td class='m nw'>INC-{i.id:03d}</td><td>{score(i.score, 'Critical' if i.score >= 90 else 'High' if i.score >= 70 else 'Medium')}</td>"
        f"<td>{esc(i.title)}</td><td class='m'>{esc(', '.join(i.entities))}</td>"
        f"<td class='r m'>{len(i.alerts)}</td><td class='m nw'>{i.start:%m-%d %H:%M}</td></tr>"
        for i in res.incidents)
    info_note = (f"<div class='infonote'><span class='sev' style='background:{SEV['Info']}22;color:#9ca3af;"
                 f"border:1px solid {SEV['Info']}55'>Info</span> <b class='m'>{len(info)}</b> informational alerts, not included above</div>")
    overview = (f"<div class='grid2'>{card('Active alerts by severity', loading.format('sevChart') + info_note, f'{len(alerts)} active')}"
                f"{card('Events by source', loading.format('srcChart'), f'{len(events):,} parsed')}</div>"
                + card("Open incidents", "<table><thead><tr><th>ID</th><th>Score</th><th>Chain</th><th>Entities</th>"
                       "<th class='r'>Alerts</th><th>Start</th></tr></thead><tbody>" + top_inc + "</tbody>"
                       f"<tfoot><tr><td colspan='4'>Total</td><td class='r m'>{in_inc}</td><td></td></tr></tfoot></table>",
                       "worst first", flush=True))

    rrows = "".join(
        f"<tr><td>{sev(r['sev'])}</td><td class='m nw'>{esc(r['id'])}</td><td>{esc(r['name'])}</td>"
        f"<td class='r m'>{r['alerts']}</td><td class='r m'>{r['events']:,}</td><td class='r m'>{r['pct']}%</td>"
        f"<td class='m nw'>{r['last']:%Y-%m-%d %H:%M}</td></tr>" for r in rules)
    rule_table = ("<table><thead><tr><th>Sev</th><th>Rule</th><th>Name</th><th class='r'>Alerts</th><th class='r'>Events</th>"
                  "<th class='r'>% of alert events</th><th>Last seen</th></tr></thead><tbody>" + rrows + "</tbody>"
                  f"<tfoot><tr><td colspan='3'>Total</td><td class='r m'>{len(alerts)}</td><td class='r m'>{total_ev:,}</td>"
                  "<td class='r m'>100%</td><td></td></tr></tfoot></table>")
    by_rule = (card("Alert events by rule", loading.format("ruleChart"), f"{total_ev:,} events across {len(alerts)} active alerts")
               + card("Rules that fired", rule_table, f"% of alert events, not of the {len(events):,} parsed", flush=True))

    timeline = (card("Alert timeline", "<div class='chart' id='tlChart' style='height:520px'>needs cdn.jsdelivr.net for charts</div>",
                     "scroll or drag to zoom")
                + "<p class='note'>One point per alert at its first event, sized by event count.</p>")

    incidents = (f"<p class='note' style='margin:0 0 12px'>{in_inc}/{len(alerts)} active alerts in {len(res.incidents)} "
                 f"incidents, joined on shared IP or account within 2h. Informational alerts aren't correlated.</p>"
                 + ("".join(incident_html(res, i) for i in res.incidents) or "<p class='dim'>No incidents.</p>"))

    ic = Counter(a.rule_id for a in info)
    names = {a.rule_id: a.name for a in info}
    isum = "".join(f"<tr><td class='m nw'>{esc(r)}</td><td>{esc(names[r])}</td><td class='r m'>{n}</td>"
                   f"<td class='r m'>{sum(a.count for a in info if a.rule_id == r):,}</td></tr>" for r, n in ic.most_common())
    irows = []
    for a in sorted(info, key=lambda a: a.first_ts):
        ti = f"<div class='ti m'>{esc(a.intel)}</div>" if a.intel else ""
        irows.append(f"<tr><td class='m nw'>{a.first_ts:%m-%d %H:%M:%S}</td><td class='m nw'>{esc(a.rule_id)}</td>"
                     f"<td class='m nw'>{esc(a.src_ip or '-')}</td><td class='r m'>{a.count}</td>"
                     f"<td class='ev'>{esc(a.description)}{ti}</td></tr>")
    irows = "".join(irows)
    informational = (card("Informational rules", "<table><thead><tr><th>Rule</th><th>Name</th><th class='r'>Alerts</th>"
                          "<th class='r'>Events</th></tr></thead><tbody>" + isum + "</tbody></table>",
                          "not scored or correlated", flush=True)
                     + card("All informational alerts", "<table><thead><tr><th>First seen</th><th>Rule</th><th>Source</th>"
                            "<th class='r'>Events</th><th>Evidence</th></tr></thead><tbody>" + irows + "</tbody></table>",
                            f"{len(info)} alerts", flush=True))

    tech = Counter(t for a in alerts for t in a.mitre)
    trows = "".join(f"<tr><td class='m'>{t}</td><td>{esc(technique_name(t))}</td><td>{esc(tactic(t))}</td>"
                    f"<td class='r m'>{n}</td></tr>" for t, n in sorted(tech.items()))
    an = ""
    if res.anomaly:
        an = (f"<p class='note'>Anomaly model: Isolation Forest, 150 trees, trained on {res.anomaly.train_windows} "
              f"user-hours of normal logins, threshold {res.anomaly.threshold:.3f}.</p>")
    attack = card("MITRE ATT&amp;CK techniques (active alerts)",
                  "<table><thead><tr><th>ID</th><th>Technique</th><th>Tactic</th><th class='r'>Alerts</th></tr></thead>"
                  "<tbody>" + trows + "</tbody></table>", flush=True) + an

    tabs = [("overview", "Overview", None), ("rules", "Alerts by rule", len(rules)), ("timeline", "Timeline", None),
            ("incidents", "Incidents", len(res.incidents)), ("info", "Informational", len(info)),
            ("attack", "ATT&amp;CK", len(tech))]
    sections = {"overview": overview, "rules": by_rule, "timeline": timeline, "incidents": incidents,
                "info": informational, "attack": attack}
    if ev:
        tabs.append(("detection", "Benchmark", None))
        sections["detection"] = evaluation_html(ev, len(info))
    tabbar = "".join(f"<button class='tab' role='tab' data-t='{k}'>{label}"
                     + (f"<span class='ct'>{n}</span>" if n is not None else "") + "</button>" for k, label, n in tabs)
    body = "".join(f"<section data-t='{k}'>{sections[k]}</section>" for k, _, _ in tabs)

    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Vigil &middot; {t0:%Y-%m-%d} to {t1:%Y-%m-%d}</title><style>{CSS}</style></head><body>
<header><div class="brand"><b>Vigil</b><span class="src m">source: {esc(src_line)}{sim_tag} | window: {t0:%Y-%m-%d} to {t1:%Y-%m-%d} UTC</span></div>
<nav class="tabs" role="tablist">{tabbar}</nav></header>
<main>{kpis}{body}</main>
<footer>{footer}</footer>
<script id="vigil-data" type="application/json">{blob}</script>
<script src="{ECHARTS}"></script>
<script>{JS}</script>
</body></html>"""
