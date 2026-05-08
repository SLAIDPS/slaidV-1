"""
SLAID HIDS — Application Log Parser
Parses application logs for errors, crashes, config access, sensitive data.
"""

import re
from typing import Optional
from central.parsers.base_parser import BaseParser, LogEvent


class AppParser(BaseParser):

    PATTERNS = {
        "app_error": re.compile(
            r"(?:ERROR|FATAL|CRITICAL|PANIC):\s+(.*)"
        ),
        "config_access": re.compile(
            r"(?:accessed|read|opened)\s+(?:by\s+)?(?:PID|process)\s+(\d+).*?(/etc/\S+|/var/\S+\.conf\S*)"
        ),
        "sensitive_data": re.compile(
            r"(?:password|secret|api_key|token|credential|connection string)\s*(?:found|exposed|detected|in)\s*[:\s]*(\S+)"
        ),
        "crash_loop": re.compile(
            r"(?:panic|fatal|segfault|core dump|SIGSEGV|SIGABRT)\s+(?:at|in)\s+(\S+)"
        ),
        "failed_app_auth": re.compile(
            r"(?:login|auth|authentication)\s+(?:failed|denied|rejected)\s+(?:for\s+)?(\S+)"
        ),
        "privilege_escalation": re.compile(
            r"(?:setuid|setgid|privilege|elevated|escalat)\s+(?:to\s+)?(\S+)"
        ),
        "unexpected_process": re.compile(
            r"(?:unexpected|unknown|unrecognized)\s+(?:process|binary|executable)\s*[:\s]*(\S+)"
        ),
        "log_tampering": re.compile(
            r"(?:truncated|modified|deleted|rotated|cleared)\s+(?:externally|manually|by\s+).*?(/var/log/\S+|\.log\b)"
        ),
    }

    def parse(self, line: str) -> Optional[LogEvent]:
        match = self.PATTERNS["app_error"].search(line)
        if match:
            detail = match.group(1).strip()
            return LogEvent(
                timestamp=self.parse_timestamp(line[:15]),
                source_ip=self.extract_ip(line),
                event_type="app_error",
                description=f"Application error: {detail}",
                raw_log=line.strip(),
                log_type="app",
                extra={"detail": detail},
            )

        match = self.PATTERNS["config_access"].search(line)
        if match:
            pid, path = match.groups()
            return LogEvent(
                timestamp=self.parse_timestamp(line[:15]),
                source_ip=self.extract_ip(line),
                event_type="config_access",
                description=f"Config file accessed: {path} by PID {pid}",
                raw_log=line.strip(),
                log_type="app",
                extra={"pid": pid, "path": path},
            )

        match = self.PATTERNS["sensitive_data"].search(line)
        if match:
            data = match.group(1).strip()
            return LogEvent(
                timestamp=self.parse_timestamp(line[:15]),
                source_ip=self.extract_ip(line),
                event_type="sensitive_data",
                description=f"Sensitive data exposure: {data}",
                raw_log=line.strip(),
                log_type="app",
                extra={"data": data},
            )

        match = self.PATTERNS["crash_loop"].search(line)
        if match:
            location = match.group(1)
            return LogEvent(
                timestamp=self.parse_timestamp(line[:15]),
                source_ip=self.extract_ip(line),
                event_type="crash",
                description=f"Application crash at {location}",
                raw_log=line.strip(),
                log_type="app",
                extra={"location": location},
            )

        match = self.PATTERNS["failed_app_auth"].search(line)
        if match:
            user = match.group(1)
            return LogEvent(
                timestamp=self.parse_timestamp(line[:15]),
                source_ip=self.extract_ip(line),
                event_type="failed_app_auth",
                description=f"Failed application auth for: {user}",
                raw_log=line.strip(),
                log_type="app",
                extra={"user": user},
            )

        match = self.PATTERNS["privilege_escalation"].search(line)
        if match:
            target = match.group(1)
            return LogEvent(
                timestamp=self.parse_timestamp(line[:15]),
                source_ip=self.extract_ip(line),
                event_type="app_privilege_escalation",
                description=f"App privilege escalation to: {target}",
                raw_log=line.strip(),
                log_type="app",
                extra={"target": target},
            )

        match = self.PATTERNS["unexpected_process"].search(line)
        if match:
            proc = match.group(1)
            return LogEvent(
                timestamp=self.parse_timestamp(line[:15]),
                source_ip=self.extract_ip(line),
                event_type="unexpected_process",
                description=f"Unexpected process detected: {proc}",
                raw_log=line.strip(),
                log_type="app",
                extra={"process": proc},
            )

        match = self.PATTERNS["log_tampering"].search(line)
        if match:
            logpath = match.group(1)
            return LogEvent(
                timestamp=self.parse_timestamp(line[:15]),
                source_ip=self.extract_ip(line),
                event_type="log_tampering",
                description=f"Log tampering detected: {logpath}",
                raw_log=line.strip(),
                log_type="app",
                extra={"log_path": logpath},
            )

        return None