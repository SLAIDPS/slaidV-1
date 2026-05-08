"""
SLAID HIDS — Database Log Parser
Parses MySQL and PostgreSQL query logs for malicious activity.
"""

import re
from typing import Optional
from central.parsers.base_parser import BaseParser, LogEvent


class DatabaseParser(BaseParser):

    PATTERNS = {
        "sql_injection": re.compile(
            r"(?i)(union\s+select|or\s+1\s*=\s*1|;\s*--|drop\s+table|delete\s+from\s+where|1\s*=\s*1\s*--)"
        ),
        "bulk_export": re.compile(
            r"(?i)(INTO\s+OUTFILE|COPY\s+.*\s+TO|pg_dump|mysqldump)"
        ),
        "schema_change": re.compile(
            r"(?i)(ALTER\s+TABLE|DROP\s+TABLE|DROP\s+DATABASE|CREATE\s+TABLE|TRUNCATE\s+TABLE)"
        ),
        "unauthorized_table": re.compile(
            r"(?i)(credit_card|ssn|password|secret|private_key|salary|bank_account)"
        ),
        "failed_login": re.compile(
            r"(?i)(access denied|authentication failed|login failed|password authentication failed|FATAL:\s*password)"
        ),
        "privilege_escalation": re.compile(
            r"(?i)(GRANT\s+ALL|GRANT\s+.*\s+TO.*WITH\s+GRANT|ALTER\s+USER|CREATE\s+USER.*ADMIN)"
        ),
        "db_creation": re.compile(
            r"(?i)(CREATE\s+DATABASE|CREATE\s+SCHEMA)"
        ),
        "drop_table": re.compile(
            r"(?i)DROP\s+TABLE\s+(IF\s+EXISTS\s+)?(\w+)"
        ),
        "backup_export": re.compile(
            r"(?i)(pg_dump|mysqldump|exp\s+|expdp\s|BACKUP\s+DATABASE)"
        ),
        "credential_in_query": re.compile(
            r"(?i)(PASSWORD\s*=?\s*['\"][^'\"]+['\"]|CREATE\s+USER.*PASSWORD|GRANT.*IDENTIFIED\s+BY)"
        ),
    }

    def parse(self, line: str) -> Optional[LogEvent]:
        match = self.PATTERNS["sql_injection"].search(line)
        if match:
            return LogEvent(
                timestamp=self.parse_timestamp(line[:15]),
                source_ip=self.extract_ip(line),
                event_type="sql_injection",
                description=f"SQL injection pattern in query: {match.group(0)[:80]}",
                raw_log=line.strip(),
                log_type="database",
                extra={"pattern": match.group(0)},
            )

        match = self.PATTERNS["bulk_export"].search(line)
        if match:
            return LogEvent(
                timestamp=self.parse_timestamp(line[:15]),
                source_ip=self.extract_ip(line),
                event_type="bulk_export",
                description=f"Bulk data export detected: {match.group(0)[:80]}",
                raw_log=line.strip(),
                log_type="database",
                extra={"pattern": match.group(0)},
            )

        match = self.PATTERNS["schema_change"].search(line)
        if match:
            return LogEvent(
                timestamp=self.parse_timestamp(line[:15]),
                source_ip=self.extract_ip(line),
                event_type="schema_change",
                description=f"Schema modification: {match.group(0)[:80]}",
                raw_log=line.strip(),
                log_type="database",
                extra={"pattern": match.group(0)},
            )

        match = self.PATTERNS["unauthorized_table"].search(line)
        if match:
            return LogEvent(
                timestamp=self.parse_timestamp(line[:15]),
                source_ip=self.extract_ip(line),
                event_type="unauthorized_table_access",
                description=f"Access to sensitive table/data: {match.group(1)}",
                raw_log=line.strip(),
                log_type="database",
                extra={"table": match.group(1)},
            )

        match = self.PATTERNS["failed_login"].search(line)
        if match:
            return LogEvent(
                timestamp=self.parse_timestamp(line[:15]),
                source_ip=self.extract_ip(line),
                event_type="db_failed_login",
                description=f"Database login failure: {match.group(0)[:80]}",
                raw_log=line.strip(),
                log_type="database",
                extra={"detail": match.group(0)},
            )

        match = self.PATTERNS["privilege_escalation"].search(line)
        if match:
            return LogEvent(
                timestamp=self.parse_timestamp(line[:15]),
                source_ip=self.extract_ip(line),
                event_type="db_privilege_escalation",
                description=f"Database privilege escalation: {match.group(0)[:80]}",
                raw_log=line.strip(),
                log_type="database",
                extra={"pattern": match.group(0)},
            )

        match = self.PATTERNS["db_creation"].search(line)
        if match:
            return LogEvent(
                timestamp=self.parse_timestamp(line[:15]),
                source_ip=self.extract_ip(line),
                event_type="db_creation",
                description=f"Unauthorized database creation: {match.group(0)[:80]}",
                raw_log=line.strip(),
                log_type="database",
                extra={"pattern": match.group(0)},
            )

        match = self.PATTERNS["drop_table"].search(line)
        if match:
            table = match.group(2)
            return LogEvent(
                timestamp=self.parse_timestamp(line[:15]),
                source_ip=self.extract_ip(line),
                event_type="drop_table",
                description=f"DROP TABLE detected: {table}",
                raw_log=line.strip(),
                log_type="database",
                extra={"table": table},
            )

        match = self.PATTERNS["backup_export"].search(line)
        if match:
            return LogEvent(
                timestamp=self.parse_timestamp(line[:15]),
                source_ip=self.extract_ip(line),
                event_type="backup_export",
                description=f"Database backup/export: {match.group(0)[:80]}",
                raw_log=line.strip(),
                log_type="database",
                extra={"pattern": match.group(0)},
            )

        match = self.PATTERNS["credential_in_query"].search(line)
        if match:
            return LogEvent(
                timestamp=self.parse_timestamp(line[:15]),
                source_ip=self.extract_ip(line),
                event_type="credential_in_query",
                description=f"Credential exposed in query: {match.group(0)[:80]}",
                raw_log=line.strip(),
                log_type="database",
                extra={"pattern": match.group(0)},
            )

        return None