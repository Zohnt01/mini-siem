"""parse -> detect (rules + anomaly) -> score -> correlate."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Optional

from .anomaly import AnomalyResult, detect
from .correlate import Incident, correlate
from .describe import describe
from .events import Event
from .intel import ThreatIntel
from .parsers import ParseStats, load_directory
from .rules import DEFAULT_RULES, Alert, Engine, Rule, load_rules
from .scoring import DEFAULT_ASSETS, load_assets, score_alert

DATA = Path(__file__).parent / "data"
ANOMALY_CONFIDENCE = 0.8


def timing(res: "Result") -> str:
    """Processing time string shared by the CLI and the report."""
    return f"{res.seconds:.2f}s ({1e6 * res.seconds / max(1, len(res.events)):.0f} \u00b5s/event)"


@dataclass
class Result:
    log_dir: Path
    events: list[Event]
    stats: ParseStats
    rules: list[Rule]
    alerts: list[Alert]
    incidents: list[Incident]
    anomaly: Optional[AnomalyResult]
    seconds: float
    info: list[Alert] = field(default_factory=list)    # informational alerts, kept out of correlation and scoring


def analyze(log_dir: str | Path, rules_path=None, intel_path=None, assets_path=None,
            use_anomaly: bool = True, seed: int = 0) -> Result:
    import time
    t0 = time.perf_counter()
    log_dir = Path(log_dir)
    events, stats = load_directory(log_dir)
    if not events:
        raise SystemExit(f"no log events found in {log_dir}")

    rules = load_rules(rules_path or DEFAULT_RULES)
    intel = ThreatIntel.load(intel_path or DATA / "threat_intel.csv")
    assets = load_assets(assets_path or DEFAULT_ASSETS)

    alerts = Engine(rules).run(events)

    an = None
    if use_anomaly:
        meta = log_dir / "meta.json"
        if meta.exists() and "train_until" in json.loads(meta.read_text()):
            train_until = datetime.fromisoformat(json.loads(meta.read_text())["train_until"])
        else:   # no meta.json: train on the first 75% of the time span
            train_until = events[0].ts + 0.75 * (events[-1].ts - events[0].ts)
        an = detect(events, train_until, seed=seed)
        alerts += an.alerts

    confidence = {r.id: r.confidence for r in rules}
    for a in alerts:
        score_alert(a, events, assets, intel, confidence.get(a.rule_id, ANOMALY_CONFIDENCE))
    by_id = {r.id: r for r in rules}
    inv_file = DATA / "inventory.json"
    inventory = ({k: v for k, v in json.loads(inv_file.read_text(encoding="utf-8")).items() if not k.startswith("_")}
                 if inv_file.exists() else {})
    for a in alerts:
        a.description = describe(a, events, by_id.get(a.rule_id), inventory)
        if a.informational:
            a.label = "Info"
    alerts.sort(key=lambda a: a.first_ts)
    info = [a for a in alerts if a.informational]
    alerts = [a for a in alerts if not a.informational]
    incidents = correlate(alerts)
    return Result(log_dir, events, stats, rules, alerts, incidents, an, time.perf_counter() - t0, info)
