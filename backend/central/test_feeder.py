"""
SLAID HIDS — Feeder Script
POSTs sample log lines to the running Central Server via HTTP.
Run AFTER starting the backend:
  1. set SLAID_ALLOW_MEMORY_STORE=true
  2. python -m central.main
  3. python -m central.test_feeder
"""

import requests
import sys

BASE = "http://localhost:8443"

BATCHES = {
    "auth": [
        "May  9 10:01:01 webserver sshd[1234]: Failed password for invalid user admin from 192.168.1.100 port 22 ssh2",
        "May  9 10:01:03 webserver sshd[1234]: Failed password for invalid user admin from 192.168.1.100 port 22 ssh2",
        "May  9 10:01:05 webserver sshd[1234]: Failed password for invalid user admin from 192.168.1.100 port 22 ssh2",
        "May  9 10:01:07 webserver sshd[1234]: Failed password for invalid user admin from 192.168.1.100 port 22 ssh2",
        "May  9 10:01:09 webserver sshd[1234]: Failed password for invalid user admin from 192.168.1.100 port 22 ssh2",
        "May  9 10:01:11 webserver sshd[1234]: Failed password for root from 192.168.1.100 port 22 ssh2",
        "May  9 10:01:13 webserver sshd[1234]: Accepted password for root from 192.168.1.100 port 22 ssh2",
        "May  9 10:05:00 webserver sudo: root : TTY=pts/0 ; PWD=/home/user ; USER=root ; COMMAND=/bin/bash",
        "May  9 10:06:00 webserver sudo: www-data : TTY=unknown ; PWD=/var/www ; USER=root ; COMMAND=/bin/sh ; user NOT in sudoers",
        "May  9 10:10:00 webserver useradd[5678]: new user: name=hacker, UID=1002, HOME=/home/hacker, shell=/bin/bash",
        "May  9 10:11:00 webserver userdel[5679]: delete user 'backup' from /etc/passwd",
    ],
    "os": [
        "May  9 10:20:01 dbserver kernel: [12345.678] Connection from 10.0.0.5:4444 to dbserver:8080 established",
        "May  9 10:21:01 dbserver systemd-resolved: Query: aaaa1e3d.data.evil.com type A IN",
        "May  9 10:21:02 dbserver systemd-resolved: Query: f7a2b1c4.data.evil.com type A IN",
        "May  9 10:21:03 dbserver systemd-resolved: Query: 9c8d7e6f.data.evil.com type A IN",
        "May  9 10:22:00 dbserver systemd[1]: Stopping fail2ban.service - Fail2Ban Service...",
        "May  9 10:22:01 dbserver systemd[1]: Stopped fail2ban.service - Fail2Ban Service.",
        "May  9 10:23:00 dbserver kernel: [12500.000] module('rootkit.ko') loaded from /tmp/",
        "May  9 10:24:00 dbserver kernel: [12600.000] SUID binary executed: /tmp/suid_shell by uid=1001",
        "May  9 10:25:01 dbserver crontab[7891]: (root) REPLACE (root)",
        "May  9 10:26:00 dbserver kernel: [12700.000] Exec of /tmp/malware.sh by uid=1002",
        "May  9 10:27:00 dbserver auditd[3210]: auditd error - auditd disabled, no events will be collected",
    ],
    "app": [
        "May  9 10:30:00 appserver myapp[4001]: ERROR: Application panic at main.rs:42 - index out of bounds",
        "May  9 10:30:05 appserver myapp[4002]: ERROR: Application panic at main.rs:42 - index out of bounds",
        "May  9 10:30:10 appserver myapp[4003]: ERROR: Application panic at main.rs:42 - index out of bounds",
        "May  9 10:30:15 appserver myapp[4004]: ERROR: Application panic at main.rs:42 - index out of bounds",
        "May  9 10:30:20 appserver myapp[4005]: ERROR: Application panic at main.rs:42 - index out of bounds",
        "May  9 10:31:00 appserver apache2[5001]: AH00116: server certificate /etc/ssl/private/server.key accessed by PID 9999",
        "May  9 10:32:00 appserver app.log: WARNING: Connection string with password found in output: postgres://admin:SuperSecret123@db:5432/prod",
        "May  9 10:33:00 appserver syslog-ng[6001]: WARNING: /var/log/app.log was truncated or modified externally",
    ],
    "database": [
        "May  9 10:40:00 dbserver mysql[7001]: SELECT * FROM users WHERE id=1 OR 1=1; -- injected",
        "May  9 10:40:01 dbserver mysql[7001]: SELECT * FROM users WHERE username='admin' UNION SELECT password FROM secrets--",
        "May  9 10:41:00 dbserver postgres[8001]: [3-1] LOG:  statement: SELECT * FROM credit_cards",
        "May  9 10:42:00 dbserver mysql[7002]: SELECT * FROM users INTO OUTFILE '/tmp/users.csv'",
        "May  9 10:42:01 dbserver mysql[7002]: SELECT * FROM payments INTO OUTFILE '/tmp/payments.csv'",
        "May  9 10:42:02 dbserver mysql[7002]: SELECT * FROM transactions INTO OUTFILE '/tmp/transactions.csv'",
        "May  9 10:43:00 dbserver postgres[8001]: [4-1] LOG:  statement: ALTER TABLE users ADD COLUMN backdoor TEXT",
        "May  9 10:44:00 dbserver mysql[7003]: DROP TABLE important_data;",
        "May  9 10:45:00 dbserver postgres[8001]: [5-1] LOG:  statement: CREATE USER backdoor WITH PASSWORD 'p@ssw0rd'",
    ],
    "web": [
        '192.168.1.50 - - [09/May/2026:10:50:00 +0000] "GET /search?q=1%20OR%201=1 HTTP/1.1" 200 1234 "-" "Mozilla/5.0"',
        '192.168.1.51 - - [09/May/2026:10:50:01 +0000] "GET /page?<script>alert(1)</script> HTTP/1.1" 200 567 "-" "Mozilla/5.0"',
        '192.168.1.52 - - [09/May/2026:10:50:02 +0000] "GET /../../../etc/passwd HTTP/1.1" 400 89 "-" "Nikto"',
        '192.168.1.53 - - [09/May/2026:10:50:03 +0000] "GET / HTTP/1.1" 200 3210 "-" "Nikto/2.1.6"',
        '192.168.1.53 - - [09/May/2026:10:50:04 +0000] "GET /admin HTTP/1.1" 403 128 "-" "Nikto/2.1.6"',
        '192.168.1.54 - - [09/May/2026:10:50:06 +0000] "GET /ping?host=127.0.0.1;cat%20/etc/passwd HTTP/1.1" 200 999 "-" "curl/7.68"',
        '192.168.1.55 - - [09/May/2026:10:50:07 +0000] "GET /wp-admin HTTP/1.1" 404 210 "-" "Mozilla/5.0"',
        '192.168.1.55 - - [09/May/2026:10:50:08 +0000] "GET /phpmyadmin HTTP/1.1" 404 210 "-" "Mozilla/5.0"',
        '192.168.1.55 - - [09/May/2026:10:50:09 +0000] "GET /.env HTTP/1.1" 404 210 "-" "Mozilla/5.0"',
        '192.168.1.55 - - [09/May/2026:10:50:10 +0000] "GET /config.php HTTP/1.1" 404 210 "-" "Mozilla/5.0"',
        '192.168.1.56 - - [09/May/2026:10:50:12 +0000] "POST /upload.php HTTP/1.1" 200 456 "-" "curl/7.68" /var/www/uploads/shell.php',
        '192.168.1.57 - - [09/May/2026:10:50:17 +0000] "GET /admin/config HTTP/1.1" 403 128 "-" "Mozilla/5.0"',
        '192.168.1.57 - - [09/May/2026:10:50:18 +0000] "GET /admin/users HTTP/1.1" 403 128 "-" "Mozilla/5.0"',
        '192.168.1.57 - - [09/May/2026:10:50:19 +0000] "GET /admin/secrets HTTP/1.1" 403 128 "-" "Mozilla/5.0"',
    ],
}

AGENT_MAP = {
    "auth": "agent-webserver-01",
    "os": "agent-dbserver-01",
    "app": "agent-appserver-01",
    "database": "agent-dbserver-01",
    "web": "agent-webserver-01",
}


def main():
    print("=" * 50)
    print("  SLAID HIDS — Log Feeder")
    print("  Feeding logs to", BASE)
    print("=" * 50)

    total_alerts = 0
    for log_type, lines in BATCHES.items():
        try:
            resp = requests.post(
                f"{BASE}/api/v1/events",
                json={
                    "log_type": log_type,
                    "lines": lines,
                    "agent_id": AGENT_MAP.get(log_type, "unknown"),
                },
                timeout=10,
            )
            data = resp.json()
            total_alerts += data.get("alerts_generated", 0)
            print(f"  [{log_type.upper():8s}] {data['lines_received']} lines -> {data['alerts_generated']} alerts (total: {data['total_stored_alerts']})")
        except requests.exceptions.ConnectionError:
            print(f"\n  ERROR: Cannot connect to {BASE}")
            print(f"  Make sure the backend is running:")
            print(f"    set SLAID_ALLOW_MEMORY_STORE=true")
            print(f"    python -m central.main")
            sys.exit(1)
        except Exception as e:
            print(f"  [{log_type.upper():8s}] ERROR: {e}")

    print(f"\n  Done! Total alerts in store: {total_alerts}")
    print(f"  Open your dashboard -> Alerts page to see them!")
    print()


if __name__ == "__main__":
    main()