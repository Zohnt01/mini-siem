"""Command line:

    python -m minisiem simulate data/sample            generate 9 days of labelled logs
    python -m minisiem run data/sample --report r.html analyze a folder of logs
    python -m minisiem evaluate                        simulate + analyze + score against ground truth
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

from .evaluate import evaluate, load_truth
from .pipeline import analyze
from .report import render
from .simulate import generate


def print_result(res, ev=None):
    print(f"\n  {len(res.events):,} events parsed in {res.seconds:.2f}s  "
          f"({', '.join(f'{k}: {v:,}' for k, v in sorted(res.stats.parsed.items()))})")
    if any(res.stats.skipped.values()):
        print(f"  skipped unparseable lines: {res.stats.skipped}")
    print(f"  {len(res.alerts)} alerts grouped into {len(res.incidents)} incidents\n")
    for inc in res.incidents:
        print(f"  #{inc.id:<2} score {inc.score:>5.1f}  {inc.start:%b %d %H:%M}  [{' > '.join(inc.stages)}]")
        print(f"       {inc.title.replace('→', '->')}")
        print(f"       {', '.join(inc.entities)}")
    if ev:
        print(f"\n  Precision {100 * ev.precision:.1f}%   Recall {100 * ev.recall:.0f}%   F1 {ev.f1:.3f}   "
              f"(recall on attacks the detectors target: {100 * ev.expected_recall:.0f}%)")
        for a in ev.attacks:
            mark = "DETECTED" if a.detected else "missed  "
            lat = "" if a.latency_s is None else f"  after {a.latency_s:.0f}s"
            print(f"   {mark}  {a.id:<4}{a.type:<22}{', '.join(a.caught_by) or '-'}{lat}")
        for f in ev.false_positives:
            print(f"   false positive: {f.name} ({f.user or f.src_ip}) at {f.first_ts:%b %d %H:%M}")
    print()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="minisiem", description="A small SIEM: log parsing, detection, correlation")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("simulate", help="generate synthetic logs with labelled attacks")
    s.add_argument("out", help="output folder")
    s.add_argument("--seed", type=int, default=7)

    for name in ("run", "evaluate"):
        p = sub.add_parser(name, help="analyze logs" if name == "run" else "simulate, analyze and score")
        if name == "run":
            p.add_argument("logs", help="folder with auth.log, web_access.log, windows_security.jsonl, firewall.csv")
        else:
            p.add_argument("--seed", type=int, default=7)
        p.add_argument("--rules", help="custom rules JSON")
        p.add_argument("--intel", help="custom threat intel CSV")
        p.add_argument("--assets", help="custom asset criticality JSON")
        p.add_argument("--no-anomaly", action="store_true", help="rules only (to compare)")
        p.add_argument("--report", help="write an HTML dashboard")
        p.add_argument("--json", help="write alerts as JSON")

    args = ap.parse_args(argv)

    if args.cmd == "simulate":
        out = generate(args.out, args.seed)
        print(f"Wrote logs and ground truth to {out}")
        return 0

    log_dir = Path(tempfile.mkdtemp(prefix="minisiem-")) if args.cmd == "evaluate" else Path(args.logs)
    if args.cmd == "evaluate":
        generate(log_dir, args.seed)

    res = analyze(log_dir, args.rules, args.intel, args.assets, use_anomaly=not args.no_anomaly)
    truth = load_truth(log_dir)
    ev = evaluate(res.alerts, truth) if truth else None
    print_result(res, ev)

    if args.report:
        Path(args.report).write_text(render(res, ev), encoding="utf-8")
        print(f"  Dashboard written to {args.report}")
    if args.json:
        rows = [{"rule": a.rule_id, "name": a.name, "detector": a.detector, "first_seen": a.first_ts.isoformat(),
                 "last_seen": a.last_ts.isoformat(), "count": a.count, "score": a.score, "label": a.label,
                 "mitre": a.mitre, "kill_chain": a.kill_chain, "src_ip": a.src_ip, "user": a.user,
                 "actor": a.actor, "host": a.host, "incident": a.incident, "intel": a.intel}
                for a in res.alerts]
        Path(args.json).write_text(json.dumps(rows, indent=2), encoding="utf-8")
        print(f"  Alerts written to {args.json}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
