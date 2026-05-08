"""
SLAID HIDS — Auth Log Parser
Parses /var/log/auth.log (sshd, sudo, su, useradd, PAM).
"""

import re
from typing import Optional
from central.parsers.base_parser import BaseParser, LogEvent


class AuthParser(BaseParser):

    PATTERNS = {
        "ssh_failed": re.compile(
            r"Failed password for (?:invalid user )?(\S+) from (\S+) port (\d+)"
        ),
        "ssh_accepted": re.compile(
            r"Accepted (\S+) for (\S+) from (\S+) port (\d+)"
        ),
        "ssh_closed": re.compile(
            r"Connection closed by (\S+) port (\d+)"
        ),
        "sudo_command": re.compile(
            r"(\S+) : TTY=(\S+) ; PWD=(\S+) ; USER=(\S+) ; COMMAND=(.*)"
        ),
        "sudo_failure": re.compile(
            r"(\S+) : TTY=(\S+) ; PWD=(\S+) ; USER=(\S+) ; COMMAND=(.*) ; user NOT in sudoers"
        ),
        "su_failure": re.compile(
            r"SU_FAILURE:su:(\S+) to (\S+) on (.*)"
        ),
        "useradd": re.compile(
            r"new user: name=(\S+), UID=(\d+), HOME=(\S+), shell=(\S+)"
        ),
        "userdel": re.compile(
            r"delete user '(\S+)' from (.*)"
        ),
        "pam_error": re.compile(
            r"pam_(\w+)\(.*\): (?:authentication failure|auth could not identify)"
        ),
    }

    def parse(self, line: str) -> Optional[LogEvent]:
        match = self.PATTERNS["ssh_failed"].search(line)
        if match:
            user, ip, port = match.groups()
            return LogEvent(
                timestamp=self.parse_timestamp(line[:15]),
                source_ip=ip,
                event_type="ssh_failed",
                description=f"Failed SSH login for user '{user}' from {ip}:{port}",
                raw_log=line.strip(),
                log_type="auth",
                extra={"user": user, "port": port},
            )

        match = self.PATTERNS["ssh_accepted"].search(line)
        if match:
            method, user, ip, port = match.groups()
            return LogEvent(
                timestamp=self.parse_timestamp(line[:15]),
                source_ip=ip,
                event_type="ssh_accepted",
                description=f"Accepted {method} login for user '{user}' from {ip}:{port}",
                raw_log=line.strip(),
                log_type="auth",
                extra={"user": user, "method": method, "port": port},
            )

        match = self.PATTERNS["ssh_closed"].search(line)
        if match:
            ip, port = match.groups()
            return LogEvent(
                timestamp=self.parse_timestamp(line[:15]),
                source_ip=ip,
                event_type="ssh_closed",
                description=f"SSH connection closed by {ip}:{port}",
                raw_log=line.strip(),
                log_type="auth",
                extra={"port": port},
            )

        match = self.PATTERNS["sudo_command"].search(line)
        if match:
            user, tty, pwd, target, cmd = match.groups()
            return LogEvent(
                timestamp=self.parse_timestamp(line[:15]),
                source_ip=self.extract_ip(line),
                event_type="sudo_command",
                description=f"Sudo: {user} ran '{cmd}' as {target} (TTY={tty})",
                raw_log=line.strip(),
                log_type="auth",
                extra={"user": user, "target": target, "command": cmd, "tty": tty},
            )

        match = self.PATTERNS["sudo_failure"].search(line)
        if match:
            user, tty, pwd, target, cmd = match.groups()
            return LogEvent(
                timestamp=self.parse_timestamp(line[:15]),
                source_ip=self.extract_ip(line),
                event_type="sudo_failure",
                description=f"Sudo failure: {user} tried '{cmd}' as {target} — NOT in sudoers",
                raw_log=line.strip(),
                log_type="auth",
                extra={"user": user, "target": target, "command": cmd},
            )

        match = self.PATTERNS["useradd"].search(line)
        if match:
            name, uid, home, shell = match.groups()
            return LogEvent(
                timestamp=self.parse_timestamp(line[:15]),
                source_ip=self.extract_ip(line),
                event_type="useradd",
                description=f"New user created: {name} (UID={uid}, home={home}, shell={shell})",
                raw_log=line.strip(),
                log_type="auth",
                extra={"user": name, "uid": uid, "home": home, "shell": shell},
            )

        match = self.PATTERNS["userdel"].search(line)
        if match:
            name, source = match.groups()
            return LogEvent(
                timestamp=self.parse_timestamp(line[:15]),
                source_ip=self.extract_ip(line),
                event_type="userdel",
                description=f"User deleted: {name} (from {source})",
                raw_log=line.strip(),
                log_type="auth",
                extra={"user": name},
            )

        match = self.PATTERNS["pam_error"].search(line)
        if match:
            module, msg = match.groups()
            return LogEvent(
                timestamp=self.parse_timestamp(line[:15]),
                source_ip=self.extract_ip(line),
                event_type="pam_error",
                description=f"PAM {module} error: {msg}",
                raw_log=line.strip(),
                log_type="auth",
                extra={"module": module},
            )

        return None