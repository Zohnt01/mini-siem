"""Parsers that turn raw log formats into normalized Events.

Supported formats:
  * Linux sshd syslog (auth.log)
  * Web server access logs (Apache/nginx "combined" format)
  * Windows Security events exported as JSON lines (4624, 4625, 4720, 4732)
  * Firewall connection logs (CSV)
"""

from __future__ import annotations

import csv
import io
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Iterator

from .events import Event

AUTH_RE = re.compile(
    r"^(?P<ts>\w{3}\s+\d{1,2} \d{2}:\d{2}:\d{2}) (?P<host>\S+) sshd\[\d+\]: "
    r"(?P<result>Failed|Accepted) (?:password|publickey) for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>[\d.:a-fA-F]+) port (?P<port>\d+)"
)

WEB_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<url>\S+) [^"]*" '
    r'(?P<status>\d{3}) (?P<size>\S+)(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?'
)

WINDOWS_ACTIONS = {
    4624: ("login", "success"),
    4625: ("login", "failure"),
    4720: ("account_created", "success"),
    4732: ("group_member_added", "success"),
}


class ParseStats:
    def __init__(self):
        self.parsed: dict[str, int] = {}
        self.skipped: dict[str, int] = {}

    def ok(self, source: str):
        self.parsed[source] = self.parsed.get(source, 0) + 1

    def skip(self, source: str):
        self.skipped[source] = self.skipped.get(source, 0) + 1


def parse_auth(lines: Iterable[str], year: int, stats: ParseStats | None = None) -> Iterator[Event]:
    """sshd lines. Syslog timestamps have no year, so the caller supplies it."""
    for line in lines:
        m = AUTH_RE.match(line.strip())
        if not m:
            if stats and line.strip():
                stats.skip("auth")
            continue
        ts = datetime.strptime(f"{year} {m['ts']}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
        if stats:
            stats.ok("auth")
        yield Event(ts, "auth", "login", "success" if m["result"] == "Accepted" else "failure",
                    host=m["host"], user=m["user"], src_ip=m["ip"], dst_port=22, raw=line.rstrip("\n"))


def parse_web(lines: Iterable[str], host: str = "web01", stats: ParseStats | None = None) -> Iterator[Event]:
    for line in lines:
        m = WEB_RE.match(line.strip())
        if not m:
            if stats and line.strip():
                stats.skip("web")
            continue
        ts = datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z")
        status = int(m["status"])
        if stats:
            stats.ok("web")
        yield Event(ts, "web", "http_request", "success" if status < 400 else "failure",
                    host=host, src_ip=m["ip"], dst_port=443, url=m["url"], status=status,
                    user_agent=m["ua"], raw=line.rstrip("\n"))


def _account(name) -> str | None:
    name = (name or "").strip().lower()
    return None if name in ("", "-") else name


def parse_windows(lines: Iterable[str], stats: ParseStats | None = None) -> Iterator[Event]:
    for line in lines:
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
            eid = int(rec["EventID"])
            action, outcome = WINDOWS_ACTIONS[eid]
            ts = datetime.fromisoformat(rec["TimeCreated"].replace("Z", "+00:00"))
        except (ValueError, KeyError, TypeError):
            if stats:
                stats.skip("windows")
            continue
        ip = rec.get("IpAddress")
        if stats:
            stats.ok("windows")
        yield Event(ts, "windows", action, outcome, host=rec.get("Computer"),
                    user=_account(rec.get("TargetUserName")),
                    actor=_account(rec.get("SubjectUserName")),
                    src_ip=ip if ip and ip != "-" else None, event_id=eid,
                    group=rec.get("GroupName"), raw=line.rstrip("\n"))


def parse_firewall(text: str, stats: ParseStats | None = None) -> Iterator[Event]:
    for row in csv.DictReader(io.StringIO(text)):
        try:
            ts = datetime.fromisoformat(row["timestamp"].replace("Z", "+00:00"))
            port = int(row["dst_port"])
        except (ValueError, KeyError, TypeError):
            if stats:
                stats.skip("firewall")
            continue
        if stats:
            stats.ok("firewall")
        yield Event(ts, "firewall", "connection", row.get("action", "allowed"),
                    src_ip=row["src_ip"], dst_ip=row["dst_ip"], dst_port=port,
                    raw=",".join(row.values()))


def load_directory(path: str | Path, year: int | None = None) -> tuple[list[Event], ParseStats]:
    """Load every known log file in a folder and merge them into one time-ordered stream."""
    path = Path(path)
    stats = ParseStats()
    events: list[Event] = []
    year = year or datetime.now(timezone.utc).year
    meta = path / "meta.json"
    if meta.exists():
        year = json.loads(meta.read_text()).get("year", year)

    def read(name):
        p = path / name
        return p.read_text(encoding="utf-8", errors="replace") if p.exists() else ""

    events += parse_auth(read("auth.log").splitlines(), year, stats)
    events += parse_web(read("web_access.log").splitlines(), stats=stats)
    events += parse_windows(read("windows_security.jsonl").splitlines(), stats)
    fw = read("firewall.csv")
    if fw:
        events += parse_firewall(fw, stats)

    events.sort(key=lambda e: e.ts)
    for i, e in enumerate(events):
        e.seq = i
    return events, stats
