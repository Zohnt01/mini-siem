"""Correlation: group related alerts into incidents.

Analysts don't want 40 alerts; they want "one attacker did these 5 things".
Two alerts are linked when they share an entity (the same source IP, or the
same user account) and happened within `max_gap` of each other. Linking is
transitive: port scan --(IP)--> brute force --(user 'deploy')--> new admin
account. Connected groups are found with a union-find (disjoint set) structure
with path compression and union by size, so linking n alerts is nearly linear.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from .mitre import kill_chain_order
from .rules import Alert


class UnionFind:
    def __init__(self, n: int):
        self.parent = list(range(n))
        self.size = [1] * n

    def find(self, x: int) -> int:
        root = x
        while self.parent[root] != root:
            root = self.parent[root]
        while self.parent[x] != root:            # path compression
            self.parent[x], x = root, self.parent[x]
        return root

    def union(self, a: int, b: int):
        ra, rb = self.find(a), self.find(b)
        if ra == rb:
            return
        if self.size[ra] < self.size[rb]:        # union by size
            ra, rb = rb, ra
        self.parent[rb] = ra
        self.size[ra] += self.size[rb]


@dataclass
class Incident:
    id: int
    alerts: list[Alert]
    score: float
    stages: list[str]
    entities: list[str]
    start: datetime = field(init=False)
    end: datetime = field(init=False)

    def __post_init__(self):
        self.start = min(a.first_ts for a in self.alerts)
        self.end = max(a.last_ts for a in self.alerts)

    @property
    def title(self) -> str:
        names = []
        for a in sorted(self.alerts, key=lambda a: a.first_ts):
            if a.name not in names:
                names.append(a.name)
        return " → ".join(names)


def correlate(alerts: list[Alert], max_gap: timedelta = timedelta(hours=2),
              ignore_users: frozenset = frozenset({"administrator", "system"})) -> list[Incident]:
    uf = UnionFind(len(alerts))
    by_entity: dict[tuple, list[int]] = defaultdict(list)
    for i, a in enumerate(alerts):
        for ent in a.entities():
            if ent[0] == "user" and ent[1] in ignore_users:
                continue
            by_entity[ent].append(i)
    for idxs in by_entity.values():
        idxs.sort(key=lambda i: alerts[i].first_ts)
        for prev, cur in zip(idxs, idxs[1:]):
            # windows overlap or are close: link them
            if alerts[cur].first_ts - alerts[prev].last_ts <= max_gap:
                uf.union(prev, cur)

    groups: dict[int, list[Alert]] = defaultdict(list)
    for i, a in enumerate(alerts):
        groups[uf.find(i)].append(a)

    incidents = []
    for members in groups.values():
        stages = sorted({a.kill_chain for a in members}, key=kill_chain_order)
        # multi-stage activity is worse than any single alert: +6 per extra kill-chain stage
        score = min(100.0, max(a.score for a in members) + 6 * (len(stages) - 1) + min(4, len(members) - 1))
        ents = sorted({f"{k}:{v}" for a in members for k, v in a.entities()})
        incidents.append(Incident(0, sorted(members, key=lambda a: a.first_ts), round(score, 1), stages, ents))

    incidents.sort(key=lambda inc: (-inc.score, inc.start))
    for n, inc in enumerate(incidents, 1):
        inc.id = n
        for a in inc.alerts:
            a.incident = n
    return incidents
