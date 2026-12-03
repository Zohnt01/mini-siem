"""Threat intelligence: a feed of known-bad IPs and networks (CIDR)."""

from __future__ import annotations

import csv
import ipaddress
from dataclasses import dataclass
from pathlib import Path


@dataclass
class Indicator:
    network: ipaddress._BaseNetwork
    confidence: int          # 0-100
    source: str
    description: str


class ThreatIntel:
    def __init__(self, indicators: list[Indicator]):
        # most specific networks first, so a /32 wins over the /24 that contains it
        self.indicators = sorted(indicators, key=lambda i: -i.network.prefixlen)
        self._cache: dict[str, Indicator | None] = {}

    @classmethod
    def load(cls, path: str | Path) -> "ThreatIntel":
        out = []
        with open(path, newline="", encoding="utf-8") as fh:
            for row in csv.DictReader(fh):
                if not row.get("indicator") or row["indicator"].startswith("#"):
                    continue
                out.append(Indicator(ipaddress.ip_network(row["indicator"].strip(), strict=False),
                                     int(row.get("confidence", 50)), row.get("source", ""),
                                     row.get("description", "")))
        return cls(out)

    def lookup(self, ip: str | None) -> Indicator | None:
        if not ip:
            return None
        if ip in self._cache:
            return self._cache[ip]
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            self._cache[ip] = None
            return None
        hit = next((i for i in self.indicators if addr.version == i.network.version and addr in i.network), None)
        self._cache[ip] = hit
        return hit
