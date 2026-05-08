"""
SLAID HIDS — Base Parser
Provides the LogEvent dataclass and BaseParser with shared utilities.
"""

import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional, Any


@dataclass
class LogEvent:
    """Normalized log event produced by all parsers."""
    timestamp: str = ""
    source_ip: str = ""
    event_type: str = ""
    description: str = ""
    raw_log: str = ""
    log_type: str = ""          # auth | os | app | database | web
    extra: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "timestamp": self.timestamp,
            "source_ip": self.source_ip,
            "event_type": self.event_type,
            "description": self.description,
            "raw_log": self.raw_log,
            "log_type": self.log_type,
            "extra": self.extra,
        }


class BaseParser:
    """Base class for all log parsers."""

    IP_RE = re.compile(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b")

    def extract_ip(self, text: str) -> str:
        match = self.IP_RE.search(text)
        return match.group(1) if match else ""

    def _parse_timestamp(self, ts_str: str) -> str:
        try:
            now = datetime.now()
            dt = datetime.strptime(f"{now.year} {ts_str.strip()}", "%Y %b %d %H:%M:%S")
            return dt.strftime("%Y-%m-%dT%H:%M:%S")
        except Exception:
            return ts_str

    def parse_timestamp(self, ts_str: str) -> str:
        """Alias for _parse_timestamp — keeps old parsers working."""
        return self._parse_timestamp(ts_str)

    def parse(self, line: str) -> Optional[LogEvent]:
        raise NotImplementedError