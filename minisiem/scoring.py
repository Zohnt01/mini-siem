"""Risk scoring: how urgent is each alert?

    score = severity x 10 x confidence x asset_weight x intel_weight     (capped at 100)

* severity: the rule's 0-10 base rating (like a CVSS base score)
* confidence: how often this rule is right (some rules are noisier)
* asset_weight: alerts on the domain controller matter more than on a laptop
* intel_weight: up to x1.5 if the source IP is on a threat intelligence feed,
  scaled by the feed's confidence

Labels reuse the CVSS v3 bands on score / 10:
Low 0.1-3.9, Medium 4.0-6.9, High 7.0-8.9, Critical 9.0-10.0.
"""

from __future__ import annotations

import json
from pathlib import Path

from .events import Event
from .intel import ThreatIntel
from .rules import Alert

DEFAULT_ASSETS = Path(__file__).parent / "data" / "assets.json"


def load_assets(path: str | Path = DEFAULT_ASSETS) -> dict[str, float]:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    return {k: float(v) for k, v in raw.items() if not k.startswith("_")}


def label(score: float) -> str:
    s = score / 10
    if s >= 9.0:
        return "Critical"
    if s >= 7.0:
        return "High"
    if s >= 4.0:
        return "Medium"
    if s > 0:
        return "Low"
    return "None"


def score_alert(alert: Alert, events: list[Event], assets: dict[str, float], intel: ThreatIntel,
                confidence: float = 1.0) -> Alert:
    targets = {alert.host}
    for seq in alert.evidence:
        e = events[seq]
        targets |= {e.host, e.dst_ip}
    asset_w = max([assets.get(t, 1.0) for t in targets if t] or [1.0])

    intel_w = 1.0
    hit = intel.lookup(alert.src_ip)
    if hit:
        intel_w = 1 + 0.5 * hit.confidence / 100
        alert.intel = f"{hit.network} ({hit.source}, {hit.confidence}% confidence): {hit.description}"

    alert.score = round(min(100.0, alert.severity * 10 * confidence * asset_w * intel_w), 1)
    alert.label = label(alert.score)
    return alert
