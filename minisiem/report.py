"""Single-file HTML dashboard (no JavaScript, no external assets)."""

from __future__ import annotations

import html
import math
from collections import Counter
from datetime import timedelta

from .evaluate import Evaluation
from .mitre import KILL_CHAIN, tactic, technique_name
from .pipeline import Result

COLORS = {"Critical": "#f43f5e", "High": "#fb923c", "Medium": "#facc15", "Low": "#60a5fa", "None": "#94a3b8"}

CSS = """
*{box-sizing:border-box}body{margin:0;background:#0b1020;color:#e2e8f0;font:14px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
main{max-width:1100px;margin:0 auto;padding:28px 20px 60px}h1{font-size:24px;margin:0}h2{font-size:17px;margin:34px 0 12px;color:#f8fafc}
.sub{color:#94a3b8;margin:4px 0 22px}.mono{font-family:ui-monospace,Consolas,monospace}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px}
.card{background:#111a33;border:1px solid #1e2a4a;border-radius:10px;padding:12px 14px}
.card .k{font-size:11px;text-transform:uppercase;letter-spacing:.06em;color:#94a3b8}.card .v{font-size:24px;font-weight:650}
.panel{background:#111a33;border:1px solid #1e2a4a;border-radius:10px;padding:14px}
.inc{background:#111a33;border:1px solid #1e2a4a;border-left:4px solid var(--c);border-radius:10px;padding:14px 16px;margin-bottom:12px}
.inc h3{margin:0 0 6px;font-size:15px}.badge{display:inline-block;padding:1px 8px;border-radius:999px;font-weight:700;font-size:12px;color:#0b1020}
.chain{display:flex;gap:4px;flex-wrap:wrap;margin:8px 0}.stage{font-size:11px;padding:2px 8px;border-radius:6px;background:#1e2a4a;color:#64748b}
.stage.on{background:#7c3aed;color:#fff}.ents{color:#94a3b8;font-size:12px}
table{width:100%;border-collapse:collapse;font-size:13px}th,td{text-align:left;padding:7px 8px;border-bottom:1px solid #1e2a4a;vertical-align:top}
th{color:#94a3b8;font-weight:600;font-size:12px}pre{background:#060a16;border:1px solid #1e2a4a;border-radius:6px;padding:8px;overflow-x:auto;font-size:11.5px;color:#cbd5e1;margin:6px 0 0}
.ok{color:#4ade80}.no{color:#f87171}details summary{cursor:pointer;color:#a5b4fc}.axis{fill:#64748b;font-size:11px}.grid{stroke:#1e2a4a}
.note{color:#94a3b8;font-size:13px}
"""


def esc(x) -> str:
    return html.escape(str(x))


def timeline(res: Result, w: int = 1060) -> str:
    alerts = res.alerts
    if not alerts:
        return "<p class='note'>No alerts.</p>"
    rows = sorted({a.rule_id for a in alerts}, key=lambda r: min(a.first_ts for a in alerts if a.rule_id == r))
    t0 = res.events[0].ts.replace(hour=0, minute=0, second=0)
    t1 = res.events[-1].ts
    span = (t1 - t0).total_seconds() or 1
    L, R, T, rh = 150, w - 15, 10, 26
    h = T + rh * len(rows) + 30
    x = lambda ts: L + (ts - t0).total_seconds() / span * (R - L)  # noqa: E731
    out = [f'<svg viewBox="0 0 {w} {h}" width="100%" role="img" aria-label="Alert timeline">']
    day = t0
    while day <= t1:
        out.append(f'<line x1="{x(day):.1f}" x2="{x(day):.1f}" y1="{T}" y2="{h - 26}" class="grid"/>')
        out.append(f'<text x="{x(day) + 3:.1f}" y="{h - 10}" class="axis">{day:%a %b %d}</text>')
        day += timedelta(days=1)
    for i, rid in enumerate(rows):
        y = T + rh * i + rh / 2
        out.append(f'<text x="{L - 8}" y="{y + 4:.1f}" class="axis" text-anchor="end">{esc(rid)}</text>')
        out.append(f'<line x1="{L}" x2="{R}" y1="{y:.1f}" y2="{y:.1f}" stroke="#16203d"/>')
        for a in alerts:
            if a.rule_id == rid:
                r = 4 + 2.2 * math.log10(a.count + 1)
                out.append(f'<circle cx="{x(a.first_ts):.1f}" cy="{y:.1f}" r="{r:.1f}" fill="{COLORS[a.label]}" '
                           f'fill-opacity="0.85"><title>{esc(a.name)} · {a.first_ts:%b %d %H:%M} · '
                           f'{a.count} events · score {a.score}</title></circle>')
    out.append("</svg>")
    return "".join(out)


def incident_html(res: Result, inc) -> str:
    label = max(inc.alerts, key=lambda a: a.score).label
    color = COLORS.get("Critical" if inc.score >= 90 else "High" if inc.score >= 70 else "Medium" if inc.score >= 40 else "Low")
    chain = "".join(f'<span class="stage{" on" if s in inc.stages else ""}">{s}</span>' for s in KILL_CHAIN)
    rows = []
    for a in inc.alerts:
        ev = "\n".join(esc(res.events[s].raw) for s in a.evidence[:4])
        more = f" (+{a.count - 4} more)" if a.count > 4 else ""
        intel = f"<br><span class='no'>Threat intel: {esc(a.intel)}</span>" if a.intel else ""
        rows.append(
            f"<tr><td class='mono'>{a.first_ts:%b %d %H:%M:%S}</td>"
            f"<td><b>{esc(a.name)}</b> <span class='note'>({esc(a.rule_id)}, {a.detector})</span><br>"
            f"<span class='note'>{esc(a.description)}</span>{intel}"
            f"<details><summary>{a.count} event{'s' if a.count != 1 else ''}{more}</summary><pre>{ev}</pre></details></td>"
            f"<td class='mono'>{', '.join(a.mitre)}</td>"
            f"<td><span class='badge' style='background:{COLORS[a.label]}'>{a.score:.0f}</span></td></tr>")
    return (f"<div class='inc' style='--c:{color}'><h3>#{inc.id} · {esc(inc.title)} "
            f"<span class='badge' style='background:{color}'>{inc.score:.0f}</span></h3>"
            f"<div class='ents mono'>{inc.start:%b %d %H:%M} – {inc.end:%b %d %H:%M} · {esc(', '.join(inc.entities))} · "
            f"highest alert: {label}</div><div class='chain'>{chain}</div>"
            f"<table><tr><th>First seen</th><th>Alert</th><th>ATT&amp;CK</th><th>Score</th></tr>{''.join(rows)}</table></div>")


def evaluation_html(ev: Evaluation) -> str:
    rows = "".join(
        f"<tr><td class='mono'>{a.id}</td><td>{esc(a.description)}</td><td class='mono'>{', '.join(a.techniques)}</td>"
        f"<td class='{'ok' if a.detected else 'no'}'>{'detected' if a.detected else 'missed'}</td>"
        f"<td class='mono'>{', '.join(a.caught_by) or '-'}</td>"
        f"<td>{'-' if a.latency_s is None else f'{a.latency_s:.0f}s'}</td></tr>" for a in ev.attacks)
    fps = "".join(f"<li><b>{esc(f.name)}</b> at {f.first_ts:%b %d %H:%M}: {esc(f.user or f.src_ip or '')} "
                  f"({esc(f.description)})</li>" for f in ev.false_positives) or "<li>None</li>"
    det = ev.by_detector
    return f"""
<div class="cards">
 <div class="card"><div class="k">Precision</div><div class="v">{100 * ev.precision:.1f}%</div></div>
 <div class="card"><div class="k">Recall</div><div class="v">{100 * ev.recall:.0f}%</div></div>
 <div class="card"><div class="k">F1 score</div><div class="v">{ev.f1:.3f}</div></div>
 <div class="card"><div class="k">Rule alerts TP / FP</div><div class="v">{det['rule']['tp']} / {det['rule']['fp']}</div></div>
 <div class="card"><div class="k">Anomaly alerts TP / FP</div><div class="v">{det['anomaly']['tp']} / {det['anomaly']['fp']}</div></div>
</div>
<div class="panel" style="margin-top:12px"><table><tr><th>ID</th><th>Attack</th><th>Techniques</th><th>Result</th><th>Caught by</th><th>Time to detect</th></tr>{rows}</table></div>
<p class="note">False positives: <ul class="note">{fps}</ul>Ground truth comes from the built-in simulator, so these numbers measure the detectors against known synthetic attacks, not real-world accuracy.</p>"""


def render(res: Result, ev: Evaluation | None = None) -> str:
    alerts = res.alerts
    labels = Counter(a.label for a in alerts)
    span = f"{res.events[0].ts:%b %d %H:%M} – {res.events[-1].ts:%b %d %H:%M} UTC"
    src = " · ".join(f"{k} {v:,}" for k, v in sorted(res.stats.parsed.items()))
    tech = Counter(t for a in alerts for t in a.mitre)
    tech_rows = "".join(f"<tr><td class='mono'>{t}</td><td>{esc(technique_name(t))}</td><td>{esc(tactic(t))}</td>"
                        f"<td>{n}</td></tr>" for t, n in sorted(tech.items()))
    cards = f"""<div class="cards">
 <div class="card"><div class="k">Events parsed</div><div class="v">{len(res.events):,}</div></div>
 <div class="card"><div class="k">Alerts</div><div class="v">{len(alerts)}</div></div>
 <div class="card"><div class="k">Incidents</div><div class="v">{len(res.incidents)}</div></div>
 <div class="card"><div class="k">Critical</div><div class="v" style="color:{COLORS['Critical']}">{labels.get('Critical', 0)}</div></div>
 <div class="card"><div class="k">High</div><div class="v" style="color:{COLORS['High']}">{labels.get('High', 0)}</div></div>
 <div class="card"><div class="k">Processing time</div><div class="v">{res.seconds:.2f}s</div></div>
</div>"""
    an = ""
    if res.anomaly:
        an = (f"<p class='note'>Anomaly model: Isolation Forest, 150 trees, trained on {res.anomaly.train_windows} "
              f"user-hours of normal logins; alert threshold {res.anomaly.threshold:.3f}.</p>")
    eval_section = f"<h2>Detection quality (vs. ground truth)</h2>{evaluation_html(ev)}" if ev else ""
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Mini SIEM report</title><style>{CSS}</style></head><body><main>
<h1>Mini SIEM · security report</h1>
<p class="sub">{span} · {src}</p>
{cards}
<h2>Alert timeline</h2><div class="panel">{timeline(res)}</div>
<h2>Incidents (related alerts grouped, worst first)</h2>
{''.join(incident_html(res, i) for i in res.incidents) or "<p class='note'>No incidents.</p>"}
<h2>MITRE ATT&amp;CK techniques seen</h2><div class="panel"><table><tr><th>ID</th><th>Technique</th><th>Tactic</th><th>Alerts</th></tr>{tech_rows}</table>{an}</div>
{eval_section}
</main></body></html>"""
