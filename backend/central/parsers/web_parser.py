"""
SLAID HIDS — Web Log Parser (Apache Combined Log Format)
Parses Apache/nginx access logs and detects web-based attacks.
"""

import re
from typing import Optional
from central.parsers.base_parser import BaseParser, LogEvent


class WebParser(BaseParser):

    COMBINED_RE = re.compile(
        r'(?P<ip>\S+) \S+ \S+ \[(?P<timestamp>[^\]]+)\] '
        r'"(?P<method>\S+) (?P<uri>\S+) \S+" '
        r'(?P<status>\d{3}) (?P<size>\d+|-) '
        r'"(?P<referer>[^"]*)" "(?P<agent>[^"]*)"'
    )

    patterns = {
        "sql_injection": re.compile(
            r"(?i)"
            r"(union\s+select|"
            r"or\s+1\s*=\s*1|"
            r"select\s+.*\s+from\s+|"
            r"insert\s+into\s+|"
            r"drop\s+table\s+|"
            r"delete\s+from\s+|"
            r"update\s+.*\s+set\s+|"
            r"';\s*--|"
            r"1\s*=\s*1\s*--|"
            r"waitfor\s+delay\s+|"
            r"benchmark\s*\(|"
            r"sleep\s*\(\s*\d|"
            r"char\s*\(\s*\d|"
            r"concat\s*\(|"
            r"group_concat\s*\()"
        ),
        "xss": re.compile(
            r"(?i)"
            r"(<script|"
            r"javascript\s*:|"
            r"on\w+\s*=\s*[\"']|"
            r"alert\s*\(|"
            r"document\.cookie|"
            r"document\.location|"
            r"eval\s*\(|"
            r"<img\s+src\s*=|"
            r"<svg\s+onload|"
            r"<iframe\s+|"
            r"%3cscript|%3e)"
        ),
        "directory_traversal": re.compile(
            r"(?:\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|\.\.%2f)"
        ),
        "path_scanning": re.compile(
            r"(?i)"
            r"(/wp-admin|/wp-login|/phpmyadmin|/admin|"
            r"/\.env|/\.git|/config\.php|/backup\.sql|"
            r"/\.htaccess|/\.htpasswd|/wp-config\.php|"
            r"/server-status|/server-info|/phpinfo|"
            r"/actuator|/\.DS_Store)"
        ),
        "web_shell_upload": re.compile(
            r"(?i)"
            r"(\.(php|jsp|asp|aspx|sh|py|cgi|pl)\s*$|"
            r"upload.*\.(php|jsp|asp|aspx|sh|py|cgi|pl)|"
            r"(c99|r57|b374k|wso|alfa|mini)\s*shell|"
            r"eval\s*\(\s*\$_POST|"
            r"eval\s*\(\s*\$_GET|"
            r"base64_decode\s*\(\s*\$_)"
        ),
        "scanner_detection": re.compile(
            r"(?i)"
            r"(nikto|nmap|nessus|openvas|acunetix|"
            r"burpsuite|sqlmap|dirbuster|gobuster|"
            r"wfuzz|masscan|zgrab|nuclei|httpx)"
        ),
        "ssrf": re.compile(
            r"(?i)"
            r"(http://(localhost|127\.0\.0\.1|10\.\d|172\.(1[6-9]|2\d|3[01])|192\.168\.|0\.0\.0\.0)|"
            r"metadata\.google|169\.254\.169\.254)"
        ),
        "rfi": re.compile(
            r"(?i)"
            r"(https?://[^\s]+\.(php|txt|inc|html?)\s*(\?|$)|"
            r"(=\s*https?://[^&\s]+))"
        ),
        "command_injection": re.compile(
            r"(?i)"
            r"(;\s*(cat|ls|id|whoami|uname|pwd|wget|curl|nc|bash|sh|python|perl|ruby)\b|"
            r"`[^`]*`|"
            r"\$\([^)]*\)|"
            r"\|\s*(cat|ls|id|whoami|uname)\b)"
        ),
        "lfi": re.compile(
            r"(?i)"
            r"(/etc/passwd|/etc/shadow|/proc/self|"
            r"/windows/system32|/var/log/|"
            r"php://filter|file:///)"
        ),
    }

    _uri_decodings = {
        "%3c": "<", "%3e": ">", "%3C": "<", "%3E": ">",
        "%27": "'", "%22": '"', "%2f": "/", "%5c": "\\",
        "%3d": "=", "%26": "&", "%20": " ",
    }

    def _decode_uri(self, uri: str) -> str:
        decoded = uri
        for enc, plain in self._uri_decodings.items():
            decoded = decoded.replace(enc, plain)
        return decoded

    def parse(self, line: str) -> Optional[LogEvent]:
        match = self.COMBINED_RE.match(line.strip())
        if not match:
            return None

        g = match.groupdict()
        uri = g["uri"]
        decoded_uri = self._decode_uri(uri)
        status = int(g["status"])
        agent = g["agent"]

        attack_type = None
        for name, pattern in self.patterns.items():
            if pattern.search(decoded_uri) or pattern.search(uri):
                attack_type = name
                break

        desc_parts = [f"{g['method']} {uri}", f"Status {status}"]
        if attack_type:
            desc_parts.append(f"Attack: {attack_type}")
        if agent and agent != "-":
            desc_parts.append(f"Agent: {agent}")

        return LogEvent(
            timestamp=self._parse_timestamp(g["timestamp"]),
            source_ip=g["ip"],
            event_type=attack_type or "http_request",
            description=" | ".join(desc_parts),
            raw_log=line.strip(),
            log_type="web",
            extra={
                "method": g["method"],
                "uri": uri,
                "status": status,
                "size": g["size"],
                "user_agent": agent,
                "referer": g["referer"],
                "attack_type": attack_type,
                "decoded_uri": decoded_uri,
            },
        )

    def _parse_timestamp(self, ts: str) -> str:
        try:
            from datetime import datetime
            dt = datetime.strptime(ts, "%d/%b/%Y:%H:%M:%S %z")
            return dt.strftime("%Y-%m-%dT%H:%M:%S")
        except Exception:
            return ts