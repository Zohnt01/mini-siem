"""The normalized event that every log source is converted into."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional


@dataclass
class Event:
    ts: datetime
    source: str                         # auth | web | windows | firewall
    action: str                         # login | http_request | connection | account_created | group_member_added
    outcome: str = "unknown"            # success | failure | allowed | blocked | unknown
    host: Optional[str] = None
    user: Optional[str] = None          # account the event is about (target)
    actor: Optional[str] = None         # account that performed it (Windows "subject")
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    dst_port: Optional[int] = None
    url: Optional[str] = None
    status: Optional[int] = None
    user_agent: Optional[str] = None
    event_id: Optional[int] = None
    group: Optional[str] = None
    raw: str = ""
    seq: int = 0                        # position in the merged stream
    intel: Optional[dict] = field(default=None, repr=False)

    def get(self, name: str):
        if name == "hour":
            return self.ts.hour
        return getattr(self, name, None)
