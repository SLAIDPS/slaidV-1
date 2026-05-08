"""
SLAID HIDS — OS / Syslog Parser
Parses syslog, kernel messages, systemd, crontab.
"""

import re
from typing import Optional
from central.parsers.base_parser import BaseParser, LogEvent


class OSParser(BaseParser):

    PATTERNS = {
        "reverse_shell": re.compile(
            r"Connection from (\S+):(\d+) to \S+:(\d+) established"
        ),
        "dns_tunneling": re.compile(
            r"Query:\s+(\S+)\s+type\s+\w+\s+IN"
        ),
        "service_stopped": re.compile(
            r"(?:Stopped|Stopping)\s+(fail2ban|ufw|iptables|firewalld|auditd|selinux)"
        ),
        "kernel_module": re.compile(
            r"module\(['\"](\S+)['\"]\)\s+loaded\s+from\s+(\S+)"
        ),
        "suid_binary": re.compile(
            r"SUID binary executed:\s+(\S+)\s+by\s+uid=(\d+)"
        ),
        "cron_modify": re.compile(
            r"crontab\[(\d+)\]:\s+\((\S+)\)\s+(LIST|REPLACE|DELETE)"
        ),
        "temp_execution": re.compile(
            r"Exec of (\S+) by uid=(\d+)"
        ),
        "auditd_disabled": re.compile(
            r"auditd\s+(?:error|disabled|stopped)"
        ),
        "oom_kill": re.compile(
            r"(?:Out of memory|oom-killer|Killed process)\s+(.*)"
        ),
        "core_dump": re.compile(
            r"core dump.*(?:written|saved|generated).*process\s+(\d+)"
        ),
        "usb_device": re.compile(
            r"(?:usb|USB)\s+\d+-\d+:\s+.*(?:new|added|connected)"
        ),
        "new_service": re.compile(
            r"(?:Created|Started)\s+(?:slice|service)\s+(\S+\.service)"
        ),
        "suspicious_connection": re.compile(
            r"(?:suspicious|unusual)\s+connection\s+from\s+(\S+)"
        ),
    }

    def parse(self, line: str) -> Optional[LogEvent]:
        match = self.PATTERNS["reverse_shell"].search(line)
        if match:
            src_ip, src_port, dst_port = match.groups()
            return LogEvent(
                timestamp=self.parse_timestamp(line[:15]),
                source_ip=src_ip,
                event_type="reverse_shell",
                description=f"Reverse shell: {src_ip}:{src_port} → port {dst_port}",
                raw_log=line.strip(),
                log_type="os",
                extra={"src_port": src_port, "dst_port": dst_port},
            )

        match = self.PATTERNS["dns_tunneling"].search(line)
        if match:
            domain = match.group(1)
            return LogEvent(
                timestamp=self.parse_timestamp(line[:15]),
                source_ip=self.extract_ip(line),
                event_type="dns_tunneling",
                description=f"DNS query for suspicious domain: {domain}",
                raw_log=line.strip(),
                log_type="os",
                extra={"domain": domain},
            )

        match = self.PATTERNS["service_stopped"].search(line)
        if match:
            service = match.group(1)
            return LogEvent(
                timestamp=self.parse_timestamp(line[:15]),
                source_ip=self.extract_ip(line),
                event_type="security_service_stopped",
                description=f"Security service stopped: {service}",
                raw_log=line.strip(),
                log_type="os",
                extra={"service": service},
            )

        match = self.PATTERNS["kernel_module"].search(line)
        if match:
            mod_name, mod_path = match.groups()
            return LogEvent(
                timestamp=self.parse_timestamp(line[:15]),
                source_ip=self.extract_ip(line),
                event_type="kernel_module_load",
                description=f"Suspicious kernel module loaded: {mod_name} from {mod_path}",
                raw_log=line.strip(),
                log_type="os",
                extra={"module": mod_name, "path": mod_path},
            )

        match = self.PATTERNS["suid_binary"].search(line)
        if match:
            binary, uid = match.groups()
            return LogEvent(
                timestamp=self.parse_timestamp(line[:15]),
                source_ip=self.extract_ip(line),
                event_type="suid_binary",
                description=f"SUID binary executed: {binary} by uid={uid}",
                raw_log=line.strip(),
                log_type="os",
                extra={"binary": binary, "uid": uid},
            )

        match = self.PATTERNS["cron_modify"].search(line)
        if match:
            pid, user, action = match.groups()
            return LogEvent(
                timestamp=self.parse_timestamp(line[:15]),
                source_ip=self.extract_ip(line),
                event_type="cron_modification",
                description=f"Crontab {action} by user {user} (PID={pid})",
                raw_log=line.strip(),
                log_type="os",
                extra={"user": user, "action": action, "pid": pid},
            )

        match = self.PATTERNS["temp_execution"].search(line)
        if match:
            path, uid = match.groups()
            return LogEvent(
                timestamp=self.parse_timestamp(line[:15]),
                source_ip=self.extract_ip(line),
                event_type="temp_execution",
                description=f"Execution from temp directory: {path} by uid={uid}",
                raw_log=line.strip(),
                log_type="os",
                extra={"path": path, "uid": uid},
            )

        match = self.PATTERNS["auditd_disabled"].search(line)
        if match:
            return LogEvent(
                timestamp=self.parse_timestamp(line[:15]),
                source_ip=self.extract_ip(line),
                event_type="auditd_disabled",
                description="Auditd has been disabled or encountered an error",
                raw_log=line.strip(),
                log_type="os",
                extra={},
            )

        match = self.PATTERNS["oom_kill"].search(line)
        if match:
            detail = match.group(1).strip()
            return LogEvent(
                timestamp=self.parse_timestamp(line[:15]),
                source_ip=self.extract_ip(line),
                event_type="oom_kill",
                description=f"OOM kill detected: {detail}",
                raw_log=line.strip(),
                log_type="os",
                extra={"detail": detail},
            )

        match = self.PATTERNS["core_dump"].search(line)
        if match:
            pid = match.group(1)
            return LogEvent(
                timestamp=self.parse_timestamp(line[:15]),
                source_ip=self.extract_ip(line),
                event_type="core_dump",
                description=f"Core dump generated by process PID={pid}",
                raw_log=line.strip(),
                log_type="os",
                extra={"pid": pid},
            )

        match = self.PATTERNS["usb_device"].search(line)
        if match:
            return LogEvent(
                timestamp=self.parse_timestamp(line[:15]),
                source_ip=self.extract_ip(line),
                event_type="usb_device",
                description="New USB device connected",
                raw_log=line.strip(),
                log_type="os",
                extra={},
            )

        match = self.PATTERNS["new_service"].search(line)
        if match:
            service = match.group(1)
            return LogEvent(
                timestamp=self.parse_timestamp(line[:15]),
                source_ip=self.extract_ip(line),
                event_type="new_systemd_service",
                description=f"New systemd service created: {service}",
                raw_log=line.strip(),
                log_type="os",
                extra={"service": service},
            )

        match = self.PATTERNS["suspicious_connection"].search(line)
        if match:
            ip = match.group(1)
            return LogEvent(
                timestamp=self.parse_timestamp(line[:15]),
                source_ip=ip,
                event_type="suspicious_connection",
                description=f"Suspicious connection from {ip}",
                raw_log=line.strip(),
                log_type="os",
                extra={},
            )

        return None