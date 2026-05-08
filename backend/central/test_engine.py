#!/usr/bin/env python3
"""
SLAID HIDS — Rule Engine Test Script
=====================================
Feeds sample log lines through all 5 parsers and the rule engine.
Run:  python -m central.test_engine   (from the backend/ folder)
"""

import sys
import time
import logging
from datetime import datetime, timezone
from pathlib import Path

# ── project root so `central.*` imports work ──
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from central.parsers.base_parser import LogEvent
from central.parsers.auth_parser import AuthParser
from central.parsers.os_parser import OSParser
from central.parsers.app_parser import AppParser
from central.parsers.database_parser import DatabaseParser
from central.parsers.web_parser import WebParser
from central.workers.rule_loader import RuleLoader
from central.workers.rule_engine import RuleEngine

logging.basicConfig(level=logging.INFO, format="%(levelname)s  %(message)s")
log = logging.getLogger("test_engine")

# ── colour helpers for terminal ──
RED = "\033[91m"
GRN = "\033[92m"
YEL = "\033[93m"
CYN = "\033[96m"
RST = "\033[0m"
BOLD = "\033[1m"


def print_alert(alert: dict):
    """Pretty-print a matched alert."""
    sev_col = {
        "critical": RED,
        "high": RED,
        "medium": YEL,
        "low": CYN,
    }.get(alert.get("severity", ""), RST)
    print(
        f"  {sev_col}{BOLD}[ALERT]{RST} "
        f"{alert['rule_name']}  "
        f"(severity={alert['severity']}, rule={alert['rule_id']})"
    )
    print(f"         Source : {alert.get('source_ip', 'N/A')}")
    print(f"         Agent  : {alert.get('agent_id', 'N/A')}")
    print(f"         Tags   : {', '.join(alert.get('tags', []))}")
    print(f"         Detail : {alert.get('description', 'N/A')}")
    print()


# ─────────────────────────────────────────────
#  SAMPLE LOG LINES — one batch per log type
# ─────────────────────────────────────────────

AUTH_LOGS = [
    # --- SSH brute-force (triggers threshold rule SSH_BRUTE_FORCE) ---
    "May  9 10:01:01 webserver sshd[1234]: Failed password for invalid user admin from 192.168.1.100 port 22 ssh2",
    "May  9 10:01:03 webserver sshd[1234]: Failed password for invalid user admin from 192.168.1.100 port 22 ssh2",
    "May  9 10:01:05 webserver sshd[1234]: Failed password for invalid user admin from 192.168.1.100 port 22 ssh2",
    "May  9 10:01:07 webserver sshd[1234]: Failed password for invalid user admin from 192.168.1.100 port 22 ssh2",
    "May  9 10:01:09 webserver sshd[1234]: Failed password for invalid user admin from 192.168.1.100 port 22 ssh2",
    "May  9 10:01:11 webserver sshd[1234]: Failed password for root from 192.168.1.100 port 22 ssh2",
    # --- Successful login after brute force (triggers SSH_SUCCESS_AFTER_BRUTE) ---
    "May  9 10:01:13 webserver sshd[1234]: Accepted password for root from 192.168.1.100 port 22 ssh2",
    # --- Sudo to root ---
    "May  9 10:05:00 webserver sudo: root : TTY=pts/0 ; PWD=/home/user ; USER=root ; COMMAND=/bin/bash",
    # --- Sudo failure ---
    "May  9 10:06:00 webserver sudo: www-data : TTY=unknown ; PWD=/var/www ; USER=root ; COMMAND=/bin/sh ; user NOT in sudoers",
    # --- Backdoor account creation ---
    "May  9 10:10:00 webserver useradd[5678]: new user: name=hacker, UID=1002, HOME=/home/hacker, shell=/bin/bash",
    # --- User deletion ---
    "May  9 10:11:00 webserver userdel[5679]: delete user 'backup' from /etc/passwd",
]

OS_LOGS = [
    # --- Reverse shell (triggers REVERSE_SHELL) ---
    "May  9 10:20:01 dbserver kernel: [12345.678] Connection from 10.0.0.5:4444 to dbserver:8080 established",
    # --- DNS tunneling ---
    "May  9 10:21:01 dbserver systemd-resolved: Query: aaaa1e3d.data.evil.com type A IN",
    "May  9 10:21:02 dbserver systemd-resolved: Query: f7a2b1c4.data.evil.com type A IN",
    "May  9 10:21:03 dbserver systemd-resolved: Query: 9c8d7e6f.data.evil.com type A IN",
    # --- Security service stopped ---
    "May  9 10:22:00 dbserver systemd[1]: Stopping fail2ban.service - Fail2Ban Service...",
    "May  9 10:22:01 dbserver systemd[1]: Stopped fail2ban.service - Fail2Ban Service.",
    # --- Suspicious kernel module ---
    "May  9 10:23:00 dbserver kernel: [12500.000] module('rootkit.ko') loaded from /tmp/",
    # --- SUID binary ---
    "May  9 10:24:00 dbserver kernel: [12600.000] SUID binary executed: /tmp/suid_shell by uid=1001",
    # --- Cron modification ---
    "May  9 10:25:00 dbserver crontab[7890]: (root) LIST (root)",
    "May  9 10:25:01 dbserver crontab[7891]: (root) REPLACE (root)",
    # --- Temp dir execution ---
    "May  9 10:26:00 dbserver kernel: [12700.000] Exec of /tmp/malware.sh by uid=1002",
    # --- Auditd disabled ---
    "May  9 10:27:00 dbserver auditd[3210]: auditd error - auditd disabled, no events will be collected",
]

APP_LOGS = [
    # --- Crash loop ---
    "May  9 10:30:00 appserver myapp[4001]: ERROR: Application panic at main.rs:42 - index out of bounds",
    "May  9 10:30:05 appserver myapp[4002]: ERROR: Application panic at main.rs:42 - index out of bounds",
    "May  9 10:30:10 appserver myapp[4003]: ERROR: Application panic at main.rs:42 - index out of bounds",
    "May  9 10:30:15 appserver myapp[4004]: ERROR: Application panic at main.rs:42 - index out of bounds",
    "May  9 10:30:20 appserver myapp[4005]: ERROR: Application panic at main.rs:42 - index out of bounds",
    # --- Config file access ---
    "May  9 10:31:00 appserver apache2[5001]: AH00116: server certificate /etc/ssl/private/server.key accessed by PID 9999",
    # --- Sensitive data exposure ---
    "May  9 10:32:00 appserver app.log: WARNING: Connection string with password found in output: postgres://admin:SuperSecret123@db:5432/prod",
    # --- Log tampering ---
    "May  9 10:33:00 appserver syslog-ng[6001]: WARNING: /var/log/app.log was truncated or modified externally",
]

DATABASE_LOGS = [
    # --- SQL injection ---
    "May  9 10:40:00 dbserver mysql[7001]: SELECT * FROM users WHERE id=1 OR 1=1; -- injected",
    "May  9 10:40:01 dbserver mysql[7001]: SELECT * FROM users WHERE username='admin' UNION SELECT password FROM secrets--",
    # --- Unauthorized table access ---
    "May  9 10:41:00 dbserver postgres[8001]: [3-1] LOG:  statement: SELECT * FROM credit_cards",
    # --- Bulk data extraction ---
    "May  9 10:42:00 dbserver mysql[7002]: SELECT * FROM users INTO OUTFILE '/tmp/users.csv'",
    "May  9 10:42:01 dbserver mysql[7002]: SELECT * FROM payments INTO OUTFILE '/tmp/payments.csv'",
    "May  9 10:42:02 dbserver mysql[7002]: SELECT * FROM transactions INTO OUTFILE '/tmp/transactions.csv'",
    # --- Schema modification ---
    "May  9 10:43:00 dbserver postgres[8001]: [4-1] LOG:  statement: ALTER TABLE users ADD COLUMN backdoor TEXT",
    # --- DROP TABLE ---
    "May  9 10:44:00 dbserver mysql[7003]: DROP TABLE important_data;",
    # --- Credential in query ---
    "May  9 10:45:00 dbserver postgres[8001]: [5-1] LOG:  statement: CREATE USER backdoor WITH PASSWORD 'p@ssw0rd'",
]

WEB_LOGS = [
    # --- SQL injection in URI ---
    '192.168.1.50 - - [09/May/2026:10:50:00 +0000] "GET /search?q=1%20OR%201=1 HTTP/1.1" 200 1234 "-" "Mozilla/5.0"',
    # --- XSS in URI ---
    '192.168.1.51 - - [09/May/2026:10:50:01 +0000] "GET /page?<script>alert(1)</script> HTTP/1.1" 200 567 "-" "Mozilla/5.0"',
    # --- Directory traversal ---
    '192.168.1.52 - - [09/May/2026:10:50:02 +0000] "GET /../../../etc/passwd HTTP/1.1" 400 89 "-" "Nikto"',
    # --- Scanner detection ---
    '192.168.1.53 - - [09/May/2026:10:50:03 +0000] "GET / HTTP/1.1" 200 3210 "-" "Nikto/2.1.6"',
    '192.168.1.53 - - [09/May/2026:10:50:04 +0000] "GET /admin HTTP/1.1" 403 128 "-" "Nikto/2.1.6"',
    '192.168.1.53 - - [09/May/2026:10:50:05 +0000] "GET /robots.txt HTTP/1.1" 200 45 "-" "Nikto/2.1.6"',
    # --- Command injection ---
    '192.168.1.54 - - [09/May/2026:10:50:06 +0000] "GET /ping?host=127.0.0.1;cat%20/etc/passwd HTTP/1.1" 200 999 "-" "curl/7.68"',
    # --- Path scanning (multiple 404s) ---
    '192.168.1.55 - - [09/May/2026:10:50:07 +0000] "GET /wp-admin HTTP/1.1" 404 210 "-" "Mozilla/5.0"',
    '192.168.1.55 - - [09/May/2026:10:50:08 +0000] "GET /phpmyadmin HTTP/1.1" 404 210 "-" "Mozilla/5.0"',
    '192.168.1.55 - - [09/May/2026:10:50:09 +0000] "GET /.env HTTP/1.1" 404 210 "-" "Mozilla/5.0"',
    '192.168.1.55 - - [09/May/2026:10:50:10 +0000] "GET /config.php HTTP/1.1" 404 210 "-" "Mozilla/5.0"',
    '192.168.1.55 - - [09/May/2026:10:50:11 +0000] "GET /backup.sql HTTP/1.1" 404 210 "-" "Mozilla/5.0"',
    # --- Web shell upload attempt ---
    '192.168.1.56 - - [09/May/2026:10:50:12 +0000] "POST /upload.php HTTP/1.1" 200 456 "-" "curl/7.68" /var/www/uploads/shell.php',
    # --- Rate limiting ---
    '10.0.0.99 - - [09/May/2026:10:50:13 +0000] "GET /api/data HTTP/1.1" 200 500 "-" "ab/2.3"',
    '10.0.0.99 - - [09/May/2026:10:50:13 +0000] "GET /api/data HTTP/1.1" 200 500 "-" "ab/2.3"',
    '10.0.0.99 - - [09/May/2026:10:50:13 +0000] "GET /api/data HTTP/1.1" 200 500 "-" "ab/2.3"',
    '10.0.0.99 - - [09/May/2026:10:50:13 +0000] "GET /api/data HTTP/1.1" 200 500 "-" "ab/2.3"',
    '10.0.0.99 - - [09/May/2026:10:50:13 +0000] "GET /api/data HTTP/1.1" 200 500 "-" "ab/2.3"',
    '10.0.0.99 - - [09/May/2026:10:50:13 +0000] "GET /api/data HTTP/1.1" 200 500 "-" "ab/2.3"',
    '10.0.0.99 - - [09/May/2026:10:50:14 +0000] "GET /api/data HTTP/1.1" 200 500 "-" "ab/2.3"',
    '10.0.0.99 - - [09/May/2026:10:50:14 +0000] "GET /api/data HTTP/1.1" 200 500 "-" "ab/2.3"',
    '10.0.0.99 - - [09/May/2026:10:50:14 +0000] "GET /api/data HTTP/1.1" 200 500 "-" "ab/2.3"',
    '10.0.0.99 - - [09/May/2026:10:50:14 +0000] "GET /api/data HTTP/1.1" 200 500 "-" "ab/2.3"',
    '10.0.0.99 - - [09/May/2026:10:50:14 +0000] "GET /api/data HTTP/1.1" 200 500 "-" "ab/2.3"',
    '10.0.0.99 - - [09/May/2026:10:50:15 +0000] "GET /api/data HTTP/1.1" 200 500 "-" "ab/2.3"',
    '10.0.0.99 - - [09/May/2026:10:50:15 +0000] "GET /api/data HTTP/1.1" 200 500 "-" "ab/2.3"',
    '10.0.0.99 - - [09/May/2026:10:50:15 +0000] "GET /api/data HTTP/1.1" 200 500 "-" "ab/2.3"',
    '10.0.0.99 - - [09/May/2026:10:50:15 +0000] "GET /api/data HTTP/1.1" 200 500 "-" "ab/2.3"',
    '10.0.0.99 - - [09/May/2026:10:50:15 +0000] "GET /api/data HTTP/1.1" 200 500 "-" "ab/2.3"',
    '10.0.0.99 - - [09/May/2026:10:50:16 +0000] "GET /api/data HTTP/1.1" 200 500 "-" "ab/2.3"',
    '10.0.0.99 - - [09/May/2026:10:50:16 +0000] "GET /api/data HTTP/1.1" 200 500 "-" "ab/2.3"',
    '10.0.0.99 - - [09/May/2026:10:50:16 +0000] "GET /api/data HTTP/1.1" 200 500 "-" "ab/2.3"',
    # --- Forbidden access ---
    '192.168.1.57 - - [09/May/2026:10:50:17 +0000] "GET /admin/config HTTP/1.1" 403 128 "-" "Mozilla/5.0"',
    '192.168.1.57 - - [09/May/2026:10:50:18 +0000] "GET /admin/users HTTP/1.1" 403 128 "-" "Mozilla/5.0"',
    '192.168.1.57 - - [09/May/2026:10:50:19 +0000] "GET /admin/secrets HTTP/1.1" 403 128 "-" "Mozilla/5.0"',
]


def run_test(parser_name: str, parser, log_lines: list, engine: RuleEngine, agent_id: str):
    """Feed log lines through a single parser + rule engine, return alert count."""
    print(f"\n{'='*60}")
    print(f"  {BOLD}{parser_name}{RST}  ({len(log_lines)} log lines)")
    print(f"{'='*60}")

    alerts = []
    engine.on_alert = lambda a: alerts.append(a)

    parsed_ok = 0
    for line in log_lines:
        event = parser.parse(line)
        if event:
            parsed_ok += 1
            engine.evaluate_event(event, agent_id=agent_id)

    print(f"  Parsed {parsed_ok}/{len(log_lines)} lines  →  {len(alerts)} alerts triggered")

    if alerts:
        for a in alerts:
            print_alert(a)
    else:
        print(f"  {YEL}No alerts triggered.{RST}")

    return len(alerts)


def main():
    print(f"\n{BOLD}{'='*60}")
    print(f"  SLAID HIDS — Rule Engine Test")
    print(f"  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{'='*60}{RST}\n")

    # ── 1. Load rules ──
    rules_dir = Path(__file__).resolve().parent / "rules"
    print(f"Loading rules from: {rules_dir}")

    loader = RuleLoader()
    total_rules = 0
    rule_files = [
        "auth_rules.yaml",
        "os_rules.yaml",
        "app_rules.yaml",
        "database_rules.yaml",
        "web_rules.yaml",
    ]
    for rf in rule_files:
        path = rules_dir / rf
        if path.exists():
            loaded = loader.load_file(str(path))
            total_rules += len(loaded)
            print(f"  ✓ {rf:25s} {len(loaded)} rules")
        else:
            print(f"  ✗ {rf:25s} NOT FOUND — skipping")

    if total_rules == 0:
        print(f"\n{RED}ERROR: No rules loaded. Make sure YAML files exist in {rules_dir}{RST}")
        sys.exit(1)

    print(f"\n  Total: {total_rules} rules loaded across {len(loader.rules)} categories")

    # ── 2. Create engine ──
    engine = RuleEngine(loader.rules)

    # ── 3. Create parsers ──
    parsers = {
        "AUTH LOGS": AuthParser(),
        "OS LOGS": OSParser(),
        "APP LOGS": AppParser(),
        "DATABASE LOGS": DatabaseParser(),
        "WEB LOGS": WebParser(),
    }

    # ── 4. Run each log batch ──
    batches = [
        ("AUTH LOGS", AUTH_LOGS, "agent-webserver-01"),
        ("OS LOGS", OS_LOGS, "agent-dbserver-01"),
        ("APP LOGS", APP_LOGS, "agent-appserver-01"),
        ("DATABASE LOGS", DATABASE_LOGS, "agent-dbserver-01"),
        ("WEB LOGS", WEB_LOGS, "agent-webserver-01"),
    ]

    total_alerts = 0
    results = []
    for name, logs, agent in batches:
        count = run_test(name, parsers[name], logs, engine, agent)
        total_alerts += count
        results.append((name, len(logs), count))

    # ── 5. Summary ──
    print(f"\n{'='*60}")
    print(f"  {BOLD}SUMMARY{RST}")
    print(f"{'='*60}")
    print(f"  {'Log Type':<20s} {'Lines':>6s} {'Alerts':>8s}")
    print(f"  {'-'*20} {'-'*6} {'-'*8}")
    for name, lines, alerts in results:
        print(f"  {name:<20s} {lines:>6d} {alerts:>8d}")
    print(f"  {'-'*20} {'-'*6} {'-'*8}")
    total_lines = sum(r[1] for r in results)
    print(f"  {'TOTAL':<20s} {total_lines:>6d} {total_alerts:>8d}")

    if total_alerts > 0:
        print(f"\n  {GRN}{BOLD}✓ Engine is working! {total_alerts} alerts detected.{RST}")
    else:
        print(f"\n  {YEL}⚠ No alerts triggered. Check if rules match sample log patterns.{RST}")

    print()


if __name__ == "__main__":
    main()