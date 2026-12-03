"""Anomaly detection with an Isolation Forest, written from scratch.

Rules catch attacks we can describe in advance. They miss an attacker
who logs in with a *stolen but valid* password: no failures, nothing to
match. So we learn what normal login behaviour looks like for each user and
flag what doesn't fit.

Isolation Forest (Liu, Ting and Zhou, 2008)
-------------------------------------------
Build many random binary trees. Each node picks a random feature and a
random split value between that feature's min and max. Normal points sit in
dense regions and need many splits before they are alone in a leaf.
Anomalies are "few and different", so they get isolated after only a few
splits. The anomaly score is

    s(x) = 2 ^ ( -E[h(x)] / c(psi) )

where h(x) is the path length to isolate x, averaged over the trees, and

    c(n) = 2 H(n-1) - 2 (n-1) / n,    H(i) ~ ln(i) + 0.5772156649 (Euler's constant)

is the average path length of an unsuccessful search in a binary search tree
of n points, used to normalize. Scores near 1 mean anomalous; scores well
below 0.5 mean normal.

Features (one row per user per hour with at least one successful login)
-------------------------------------------------------
logins, failures, distinct source IPs, distinct hosts, share of source IPs
never seen for this user during training, hour of day (as sin and cos, so
23:00 and 00:00 are neighbours), and weekend flag.
"""

from __future__ import annotations

import math
import random
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime

from .events import Event
from .rules import Alert

EULER = 0.5772156649015329
FEATURES = ["logins", "failures", "distinct_ips", "distinct_hosts", "new_ip_share",
            "hour_sin", "hour_cos", "weekend"]


def c(n: int) -> float:
    if n <= 1:
        return 0.0
    if n == 2:
        return 1.0
    return 2 * (math.log(n - 1) + EULER) - 2 * (n - 1) / n


class _Node:
    __slots__ = ("feature", "split", "left", "right", "size")

    def __init__(self, feature=-1, split=0.0, left=None, right=None, size=0):
        self.feature, self.split, self.left, self.right, self.size = feature, split, left, right, size


class IsolationForest:
    def __init__(self, n_trees: int = 150, sample_size: int = 256, seed: int = 0):
        self.n_trees = n_trees
        self.sample_size = sample_size
        self.rng = random.Random(seed)
        self.trees: list[_Node] = []
        self.psi = 0

    def fit(self, X: list[list[float]]) -> "IsolationForest":
        if not X:
            raise ValueError("no training data")
        self.psi = min(self.sample_size, len(X))
        limit = math.ceil(math.log2(max(self.psi, 2)))
        self.trees = [self._build(self.rng.sample(X, self.psi), 0, limit) for _ in range(self.n_trees)]
        return self

    def _build(self, X, depth, limit) -> _Node:
        if depth >= limit or len(X) <= 1:
            return _Node(size=len(X))
        dims = len(X[0])
        candidates = [f for f in range(dims) if min(r[f] for r in X) < max(r[f] for r in X)]
        if not candidates:
            return _Node(size=len(X))          # all points identical
        f = self.rng.choice(candidates)
        lo, hi = min(r[f] for r in X), max(r[f] for r in X)
        split = self.rng.uniform(lo, hi)
        left = [r for r in X if r[f] < split]
        right = [r for r in X if r[f] >= split]
        return _Node(f, split, self._build(left, depth + 1, limit), self._build(right, depth + 1, limit))

    @staticmethod
    def _path(x, node: _Node) -> float:
        depth = 0
        while node.left is not None:
            node = node.left if x[node.feature] < node.split else node.right
            depth += 1
        return depth + c(node.size)

    def score(self, x: list[float]) -> float:
        h = sum(self._path(x, t) for t in self.trees) / len(self.trees)
        return 2 ** (-h / c(self.psi))


@dataclass
class Window:
    user: str
    start: datetime
    features: list[float]
    events: list[Event]
    score: float = 0.0


def build_windows(events: list[Event], known_ips: dict[str, set[str]]) -> list[Window]:
    buckets: dict[tuple[str, datetime], list[Event]] = defaultdict(list)
    for e in events:
        if e.action == "login" and e.user:
            buckets[(e.user, e.ts.replace(minute=0, second=0, microsecond=0))].append(e)
    out = []
    for (user, hour), evs in sorted(buckets.items(), key=lambda kv: kv[0][1]):
        if not any(e.outcome == "success" for e in evs):
            continue        # failures alone are the rules' job; we look for odd *successful* access
        ips = {e.src_ip for e in evs if e.src_ip}
        known = known_ips.get(user, set())
        angle = 2 * math.pi * hour.hour / 24
        out.append(Window(user, hour, [
            sum(e.outcome == "success" for e in evs),
            sum(e.outcome == "failure" for e in evs),
            len(ips),
            len({e.host for e in evs if e.host}),
            (len(ips - known) / len(ips)) if ips else 0.0,
            math.sin(angle),
            math.cos(angle),
            1.0 if hour.weekday() >= 5 else 0.0,
        ], evs))
    return out


@dataclass
class AnomalyResult:
    threshold: float
    train_windows: int
    test_windows: list[Window]
    alerts: list[Alert]


def detect(events: list[Event], train_until: datetime, seed: int = 0,
           quantile: float = 0.995, margin: float = 0.03) -> AnomalyResult:
    """Train on events before `train_until`, score the rest.

    The alert threshold is set from the training data itself: a little above
    the 99.5th percentile of normal scores. No labels are needed.
    """
    train_events = [e for e in events if e.ts < train_until]
    test_events = [e for e in events if e.ts >= train_until]

    known_ips: dict[str, set[str]] = defaultdict(set)
    for e in train_events:
        if e.action == "login" and e.outcome == "success" and e.user and e.src_ip:
            known_ips[e.user].add(e.src_ip)

    # During training every IP is "known" by definition, so measure novelty
    # day by day instead: an IP counts as new if the user hadn't used it on earlier days.
    train_windows = []
    seen: dict[str, set[str]] = defaultdict(set)
    by_day: dict = defaultdict(list)
    for e in train_events:
        by_day[e.ts.date()].append(e)
    for day in sorted(by_day):
        ws = build_windows(by_day[day], seen)
        train_windows += ws
        for e in by_day[day]:
            if e.action == "login" and e.outcome == "success" and e.user and e.src_ip:
                seen[e.user].add(e.src_ip)
    # the first day has no history, so everything looks new; skip it
    first_day = min(by_day) if by_day else None
    train_windows = [w for w in train_windows if w.start.date() != first_day] or train_windows

    forest = IsolationForest(seed=seed).fit([w.features for w in train_windows])
    train_scores = sorted(forest.score(w.features) for w in train_windows)
    q = train_scores[min(len(train_scores) - 1, int(quantile * len(train_scores)))]
    threshold = q + margin

    test_windows = build_windows(test_events, known_ips)
    alerts = []
    for w in test_windows:
        w.score = forest.score(w.features)
        if w.score >= threshold:
            ips = sorted({e.src_ip for e in w.events if e.src_ip})
            feats = dict(zip(FEATURES, w.features))
            alerts.append(Alert(
                rule_id="ANOMALY-LOGIN", name="Unusual login behaviour", detector="anomaly",
                ts=w.events[-1].ts, first_ts=w.events[0].ts, last_ts=w.events[-1].ts,
                severity=round(min(10.0, 5 + 20 * (w.score - threshold)), 1),
                mitre=["T1078"], kill_chain="Exploitation",
                group={"user": w.user, "hour": w.start.isoformat()}, count=len(w.events),
                evidence=[e.seq for e in w.events][:25],
                description=(f"anomaly score {w.score:.3f} (threshold {threshold:.3f}): "
                             f"{int(feats['logins'])} logins to {int(feats['distinct_hosts'])} hosts at "
                             f"{w.start:%H}:00 from {', '.join(ips)}"
                             + (" (IP never seen for this user)" if feats["new_ip_share"] > 0 else "")),
                src_ip=ips[0] if len(ips) == 1 else None, user=w.user,
                host=w.events[0].host,
            ))
    return AnomalyResult(threshold, len(train_windows), test_windows, alerts)
