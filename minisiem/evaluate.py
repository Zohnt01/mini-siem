"""Measure detection quality against the simulator's ground truth.

* An alert is a **true positive** if it involves an attacker's IP or account
  and falls inside that attack's time window (with a little slack). Otherwise
  it is a **false positive**: an alarm about something harmless.
* An attack is **detected** if at least one matching alert maps to one of the
  attack's MITRE techniques.

    precision = TP alerts / all alerts      (how many alarms were real)
    recall    = detected attacks / attacks  (how many attacks were caught)
    F1        = 2PR / (P + R)
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Optional

from .rules import Alert

LATE_SLACK = timedelta(minutes=10)
EARLY_SLACK = timedelta(minutes=1)


@dataclass
class AttackResult:
    id: str
    type: str
    description: str
    expect: str
    techniques: list[str]
    detected: bool
    caught_by: list[str]
    latency_s: Optional[float]


@dataclass
class Evaluation:
    precision: float
    recall: float
    f1: float
    true_positives: int
    false_positives: list[Alert]
    attacks: list[AttackResult]
    by_detector: dict[str, dict[str, int]]

    @property
    def expected_recall(self) -> float:
        """Recall on the attacks the detectors were designed to catch (excludes 'evades')."""
        fair = [a for a in self.attacks if a.expect != "evades"]
        return sum(a.detected for a in fair) / len(fair) if fair else 0.0


def load_truth(log_dir: str | Path) -> list[dict]:
    p = Path(log_dir) / "ground_truth.json"
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else []


def _matches(alert: Alert, atk: dict) -> bool:
    start = datetime.fromisoformat(atk["start"]) - EARLY_SLACK
    end = datetime.fromisoformat(atk["end"]) + LATE_SLACK
    if alert.first_ts > end or alert.last_ts < start:
        return False
    return (alert.src_ip in atk["ips"]) or (alert.user in atk["users"]) or (alert.actor in atk["users"])


def evaluate(alerts: list[Alert], truth: list[dict]) -> Evaluation:
    tp, fps = 0, []
    by_det = {"rule": {"tp": 0, "fp": 0}, "anomaly": {"tp": 0, "fp": 0}}
    for a in alerts:
        hit = any(_matches(a, atk) for atk in truth)
        tp += hit
        by_det[a.detector]["tp" if hit else "fp"] += 1
        if not hit:
            fps.append(a)

    results = []
    for atk in truth:
        relevant = [a for a in alerts if _matches(a, atk) and set(a.mitre) & set(atk["techniques"])]
        start = datetime.fromisoformat(atk["start"])
        first = min((a.ts for a in relevant), default=None)
        results.append(AttackResult(
            atk["id"], atk["type"], atk["description"], atk["expect"], atk["techniques"], bool(relevant),
            sorted({a.rule_id for a in relevant}),
            (first - start).total_seconds() if first else None,
        ))

    precision = tp / len(alerts) if alerts else 0.0
    recall = sum(r.detected for r in results) / len(results) if results else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return Evaluation(precision, recall, f1, tp, fps, results, by_det)
