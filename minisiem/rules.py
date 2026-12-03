"""Streaming detection rule engine.

Rules are data (see default_rules.json), not code. There are four kinds:

  match      one event is enough              (an account was added to Administrators)
  threshold  N matching events in a window    (10 failed logins in 5 minutes)
  distinct   N *different* values in a window (25 different ports in 60 seconds)
  sequence   N of event A, then event B       (8 failures, then a successful login)

Events are processed one at a time in time order, so the same engine works
on a file or on a live feed. Every window is a deque: new events go on the
right and expired ones come off the left, so each event costs O(1) amortized
time no matter how big the window is. For "distinct" rules a Counter tracks
how many times each value is in the window, so the distinct count is always
just len(counter), with no rescanning.

After a rule fires for a group (say an IP), it is "cooling down" for one window
length: further matching events are added to that same alert instead of
creating hundreds of duplicates. This is alert aggregation.
"""

from __future__ import annotations

import json
import re
from collections import Counter, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Callable, Optional

from .events import Event

DEFAULT_RULES = Path(__file__).parent / "data" / "default_rules.json"
MAX_EVIDENCE = 25


def compile_filter(spec: dict) -> Callable[[Event], bool]:
    """Turn {"source": "auth", "status_gte": 400, "url_regex": "..."} into a predicate."""
    tests = []
    for key, want in spec.items():
        if key.endswith("_regex"):
            name, rx = key[:-6], re.compile(want)
            tests.append(lambda e, n=name, rx=rx: rx.search(str(e.get(n) or "")) is not None)
        elif key.endswith("_not_in"):
            name, s = key[:-7], set(want)
            tests.append(lambda e, n=name, s=s: e.get(n) not in s)
        elif key.endswith("_in"):
            name, s = key[:-3], set(want)
            tests.append(lambda e, n=name, s=s: e.get(n) in s)
        elif key.endswith("_gte"):
            name = key[:-4]
            tests.append(lambda e, n=name, w=want: e.get(n) is not None and e.get(n) >= w)
        elif key.endswith("_lte"):
            name = key[:-4]
            tests.append(lambda e, n=name, w=want: e.get(n) is not None and e.get(n) <= w)
        else:
            tests.append(lambda e, n=key, w=want: e.get(n) == w)
    return lambda e: all(t(e) for t in tests)


@dataclass
class Rule:
    id: str
    name: str
    type: str
    severity: float                      # 0-10, like a CVSS base score
    mitre: list[str]
    kill_chain: str
    description: str = ""
    filter: dict = field(default_factory=dict)
    group_by: list[str] = field(default_factory=list)
    window_s: int = 0
    threshold: int = 1
    distinct_field: Optional[str] = None
    then: Optional[dict] = None          # second step of a sequence rule
    confidence: float = 1.0

    def __post_init__(self):
        if self.type not in ("match", "threshold", "distinct", "sequence"):
            raise ValueError(f"rule {self.id}: unknown type {self.type}")
        if self.type == "distinct" and not self.distinct_field:
            raise ValueError(f"rule {self.id}: distinct rules need distinct_field")
        if self.type == "sequence" and not self.then:
            raise ValueError(f"rule {self.id}: sequence rules need a 'then' filter")
        self.matches = compile_filter(self.filter)
        self.then_matches = compile_filter(self.then) if self.then else None
        self.window = timedelta(seconds=self.window_s)

    def key(self, e: Event):
        k = tuple(e.get(f) for f in self.group_by)
        return None if any(v is None for v in k) else k


def load_rules(path: str | Path = DEFAULT_RULES) -> list[Rule]:
    return [Rule(**r) for r in json.loads(Path(path).read_text(encoding="utf-8"))]


@dataclass
class Alert:
    rule_id: str
    name: str
    detector: str                         # "rule" or "anomaly"
    ts: datetime                          # when it fired
    first_ts: datetime
    last_ts: datetime
    severity: float
    mitre: list[str]
    kill_chain: str
    group: dict
    count: int
    evidence: list[int]                   # event sequence numbers
    description: str = ""
    src_ip: Optional[str] = None
    user: Optional[str] = None
    actor: Optional[str] = None
    host: Optional[str] = None
    score: float = 0.0
    label: str = ""
    intel: Optional[str] = None
    incident: Optional[int] = None

    def entities(self) -> set[tuple[str, str]]:
        out = set()
        if self.src_ip:
            out.add(("ip", self.src_ip))
        for u in (self.user, self.actor):
            if u:
                out.add(("user", u))
        return out


class Engine:
    def __init__(self, rules: list[Rule]):
        self.rules = rules
        self.windows: dict[tuple, deque] = {}
        self.counters: dict[tuple, Counter] = {}
        self.cooldown: dict[tuple, Alert] = {}
        self.alerts: list[Alert] = []

    def _expire(self, state_key, now: datetime, window: timedelta, distinct: bool = False):
        dq = self.windows[state_key]
        while dq and now - dq[0][0] > window:
            _, value, _ = dq.popleft()
            if distinct:
                c = self.counters[state_key]
                c[value] -= 1
                if c[value] == 0:
                    del c[value]
        return dq

    def _cooling(self, rule: Rule, key, now: datetime) -> bool:
        active = self.cooldown.get((rule.id, key))
        return active is not None and now - active.last_ts <= rule.window

    def _fire(self, rule: Rule, key, e: Event, count: int, first_ts: datetime, evidence: list[int]) -> Optional[Alert]:
        ck = (rule.id, key)
        active = self.cooldown.get(ck)
        if active and e.ts - active.last_ts <= rule.window:
            # still cooling down: fold this event into the existing alert
            active.count += 1
            active.last_ts = e.ts
            if len(active.evidence) < MAX_EVIDENCE:
                active.evidence.append(e.seq)
            return None
        alert = Alert(
            rule_id=rule.id, name=rule.name, detector="rule", ts=e.ts, first_ts=first_ts, last_ts=e.ts,
            severity=rule.severity, mitre=list(rule.mitre), kill_chain=rule.kill_chain,
            group=dict(zip(rule.group_by, key)), count=count, evidence=evidence[:MAX_EVIDENCE],
            description=rule.description, src_ip=e.src_ip, host=e.host,
        )
        # Counting rules aggregate many events (e.g. 40 guesses at different usernames),
        # so one event's user would be misleading. Only keep it when it's meaningful.
        if rule.type in ("match", "sequence") or "user" in rule.group_by:
            alert.user, alert.actor = e.user, e.actor
        self.cooldown[ck] = alert
        self.alerts.append(alert)
        return alert

    def process(self, e: Event) -> list[Alert]:
        fired = []
        for rule in self.rules:
            if rule.type == "sequence":
                key = rule.key(e)
                if key is None:
                    continue
                sk = (rule.id, key)
                if rule.matches(e):
                    self.windows.setdefault(sk, deque()).append((e.ts, None, e.seq))
                    self._expire(sk, e.ts, rule.window)
                elif rule.then_matches(e) and sk in self.windows:
                    dq = self._expire(sk, e.ts, rule.window)
                    if len(dq) >= rule.threshold:
                        a = self._fire(rule, key, e, len(dq) + 1, dq[0][0], [s for *_, s in dq][-10:] + [e.seq])
                        dq.clear()
                        if a:
                            fired.append(a)
                continue

            if not rule.matches(e):
                continue
            key = rule.key(e)
            if key is None:
                continue

            if rule.type == "match":
                a = self._fire(rule, key, e, 1, e.ts, [e.seq])
            elif rule.type == "threshold":
                sk = (rule.id, key)
                self.windows.setdefault(sk, deque()).append((e.ts, None, e.seq))
                dq = self._expire(sk, e.ts, rule.window)
                a = None
                if len(dq) >= rule.threshold or self._cooling(rule, key, e.ts):
                    a = self._fire(rule, key, e, len(dq), dq[0][0], [s for *_, s in dq])
            else:  # distinct
                sk = (rule.id, key)
                value = e.get(rule.distinct_field)
                self.windows.setdefault(sk, deque()).append((e.ts, value, e.seq))
                c = self.counters.setdefault(sk, Counter())
                c[value] += 1
                dq = self._expire(sk, e.ts, rule.window, distinct=True)
                a = None
                if len(c) >= rule.threshold or self._cooling(rule, key, e.ts):
                    a = self._fire(rule, key, e, len(c), dq[0][0], [s for *_, s in dq])
            if a:
                fired.append(a)
        return fired

    def run(self, events) -> list[Alert]:
        for e in events:
            self.process(e)
        return self.alerts
