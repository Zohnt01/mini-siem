"""Per-alert evidence text, built from the events that matched."""

from __future__ import annotations

from collections import Counter
from datetime import timedelta
from typing import Optional
from urllib.parse import unquote

from .events import Event
from .rules import Alert, Rule


def span(d: timedelta) -> str:
    s = int(d.total_seconds())
    if s < 120:
        return f"{s}s"
    if s < 7200:
        return f"{s // 60}m{s % 60:02d}s"
    return f"{s // 3600}h{(s % 3600) // 60:02d}m"


def per(rule: Rule) -> str:
    s = rule.window_s
    w = f"{s}s" if s < 120 else f"{s // 60}m" if s < 7200 else f"{s // 3600}h"
    return f"{rule.threshold} per {w}"


def ua(events) -> str:
    c = Counter(e.user_agent for e in events if e.user_agent)
    if not c:
        return "-"
    u = c.most_common(1)[0][0]
    return u if len(u) <= 48 else u[:45] + "..."


def top(values, n: int = 3) -> str:
    c = Counter(v for v in values if v)
    if not c:
        return "-"
    names = [v for v, _ in c.most_common(n)]
    extra = len(c) - len(names)
    return ", ".join(names) + (f" (+{extra} more)" if extra > 0 else "")


def codes(events) -> str:
    c = Counter(e.status for e in events if e.status)
    return ", ".join(f"{k} x{v}" for k, v in sorted(c.items()))


def matched_events(alert: Alert, events: list[Event], rule: Rule) -> list[Event]:
    """Events in the alert's time range that the rule matches for the same group."""
    out = []
    for e in events:
        if e.ts < alert.first_ts:
            continue
        if e.ts > alert.last_ts:
            break
        if any(e.get(k) != v for k, v in alert.group.items()):
            continue
        if rule.matches(e) or (rule.then_matches and rule.then_matches(e)):
            out.append(e)
    return out


def describe(alert: Alert, events: list[Event], rule: Optional[Rule], inventory: Optional[dict] = None) -> str:
    inv = inventory or {}

    def name(ip):
        return f"{inv[ip]} ({ip})" if ip in inv else ip

    if alert.detector != "rule" or rule is None:
        return alert.description
    m = matched_events(alert, events, rule) or [events[s] for s in alert.evidence]
    first = m[0]
    ip, host = alert.src_ip or first.src_ip, alert.host or first.host
    t = span(alert.last_ts - alert.first_ts)
    rid = alert.rule_id

    if rid == "BRUTE-FORCE":
        kind = "SSH logins" if first.source == "auth" else "Windows logons (EventID 4625)"
        return (f"Threshold exceeded: {alert.count} failed {kind} from {ip} on {host} in {t} "
                f"(limit {per(rule)}). Accounts tried: {top(e.user for e in m)}.")
    if rid == "BRUTE-SUCCESS":
        ok = [e for e in m if e.outcome == "success"]
        fails = [e for e in m if e.outcome == "failure"]
        user = ok[-1].user if ok else alert.user
        kind = "SSH logins" if first.source == "auth" else "Windows logons"
        return (f"Sequence matched: {len(fails)} failed {kind} followed by auth success for user "
                f"'{user}' from {ip} on {host} within {t}.")
    if rid == "PASSWORD-SPRAY":
        per_user = Counter(e.user for e in m)
        return (f"{len(per_user)} distinct accounts failed logon from {ip} on {host} within {t} "
                f"(EventID 4625, {len(m)} attempts, max {max(per_user.values())} per account). "
                f"Accounts tried: {top([e.user for e in m], 4)}.")
    if rid == "PORT-SCAN":
        ports = {e.dst_port for e in m}
        open_ports = sorted({e.dst_port for e in m if e.outcome == "allowed"})
        blocked = sum(e.outcome == "blocked" for e in m)
        dst = top([name(e.dst_ip) for e in m], 2)
        return (f"{len(ports)} distinct dst ports probed on {dst} from {ip} in {t}; {blocked}/{len(m)} blocked. "
                f"Allowed: {', '.join(f'{p}/tcp' for p in open_ports) or 'none'}.")
    if rid in ("WEB-SQLI", "WEB-TRAVERSAL"):
        what = "SQLi" if rid == "WEB-SQLI" else "path traversal"
        sample = unquote(m[0].url or "")[:80]
        return (f"{len(m)} requests from {ip} matched {what} signatures in {t}; UA '{ua(m)}'; "
                f"responses: {codes(m)}. Sample: {sample}")
    if rid == "WEB-SCANNER":
        paths = {e.url for e in m}
        return (f"{alert.count} HTTP 4xx/5xx responses to {ip} in {t} (limit {per(rule)}); "
                f"{len(paths)} distinct paths; UA '{ua(m)}'; responses: {codes(m)}.")
    if rid == "NEW-ACCOUNT":
        return f"EventID 4720: local user account '{first.user}' created by '{first.actor or '-'}' on {first.host}."
    if rid == "ADMIN-GROUP-ADD":
        return (f"EventID 4732: '{first.user}' added to '{first.group}' by '{first.actor or '-'}' "
                f"on {first.host}.")
    if rid == "SSH-AUTH-FAIL":
        return f"{alert.count} failed SSH logins from {ip} on {host} in {t}. Accounts tried: {top([e.user for e in m], 4)}."
    if rid == "WEB-PROBE":
        return (f"{len(m)} requests for known-sensitive paths from {ip} in {t}: {top([e.url for e in m], 3)}; "
                f"UA '{ua(m)}'; responses: {codes(m)}.")
    if rid == "FW-INBOUND-DENY":
        ports = sorted({e.dst_port for e in m})
        return (f"{alert.count} denied inbound connections from {ip} to {top([name(e.dst_ip) for e in m], 1)} in {t}; "
                f"ports: {', '.join(map(str, ports))}.")
    return alert.description
