#!/usr/bin/env python3
"""Feed attack scenario logs into SLAID Central via the simulation endpoint.

Usage:
    python scripts/feed_alerts.py                   # Full attack scenario
    python scripts/feed_alerts.py --custom           # Custom log batch
    python scripts/feed_alerts.py --clear            # Clear all logs/alerts
    python scripts/feed_alerts.py --scenario brute   # SSH brute force only
    python scripts/feed_alerts.py --url http://...   # Custom central URL
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone

import requests

CENTRAL_URL = "http://127.0.0.1:8443"
DEFAULT_USER = "secops"
DEFAULT_PASS = "Security@12345!"


def login(base_url: str, username: str, password: str) -> str:
    """Login and return JWT access token."""
    resp = requests.post(
        f"{base_url}/api/v1/auth/login",
        json={"identifier": username, "password": password},
        timeout=10,
    )
    resp.raise_for_status()
    data = resp.json()
    token = data.get("access_token")
    if not token:
        print(f"Login failed: {data}", file=sys.stderr)
        sys.exit(1)
    print(f"  Logged in as {username}")
    return token


def feed_scenario(base_url: str, token: str, scenario: str = "full") -> dict:
    """Send a pre-built attack scenario."""
    payload: dict = {}
    if scenario != "full":
        pass
    resp = requests.post(
        f"{base_url}/api/v1/simulate/attack-scenario",
        json=payload,
        headers={"Authorization": f"Bearer {token}"},
        timeout=15,
    )
    resp.raise_for_status()
    data = resp.json()
    print(f"  Queued {data['queued']} log entries")
    return data


def feed_custom(base_url: str, token: str) -> dict:
    """Send a custom batch of attack logs."""
    now = datetime.now(timezone.utc).isoformat()
    logs = []

    for i in range(10):
        logs.append({
            "log_type": "auth",
            "timestamp": now,
            "raw_message": f"sshd[{2000+i}]: Failed password for root from 172.16.0.50 port 22 ssh2",
            "ip": "172.16.0.50",
            "status": "failed",
            "event": "ssh_login",
            "user": "root",
        })

    logs.append({
        "log_type": "web",
        "timestamp": now,
        "raw_message": "POST /api/users?id=1; DROP TABLE users; -- HTTP/1.1",
        "ip": "172.16.0.100",
        "url": "/api/users?id=1; DROP TABLE users; --",
        "userAgent": "sqlmap/1.7",
        "port": 443,
    })

    logs.append({
        "log_type": "web",
        "timestamp": now,
        "raw_message": "GET /page?q=<img src=x onerror=alert(1)> HTTP/1.1",
        "ip": "172.16.0.100",
        "url": "/page?q=<img src=x onerror=alert(1)>",
        "userAgent": "Mozilla/5.0",
        "port": 443,
    })

    logs.append({
        "log_type": "web",
        "timestamp": now,
        "raw_message": "GET /files/../../../etc/shadow HTTP/1.1",
        "ip": "172.16.0.100",
        "url": "/files/../../../etc/shadow",
        "userAgent": "dirbuster/1.0",
        "port": 80,
    })

    logs.append({
        "log_type": "auth",
        "timestamp": now,
        "raw_message": "sudo: nobody : authentication failure; COMMAND=/usr/bin/cat /etc/shadow",
        "ip": "172.16.0.77",
        "status": "failed",
        "event": "sudo",
        "user": "nobody",
    })

    resp = requests.post(
        f"{base_url}/api/v1/simulate/ingest",
        json={"agent_id": "custom-feeder", "logs": logs},
        headers={"Authorization": f"Bearer {token}"},
        timeout=15,
    )
    resp.raise_for_status()
    data = resp.json()
    print(f"  Queued {data['queued']} custom log entries")
    return data


def clear_data(base_url: str, token: str) -> dict:
    """Clear all logs and alerts."""
    resp = requests.post(
        f"{base_url}/api/v1/simulate/clear",
        headers={"Authorization": f"Bearer {token}"},
        timeout=10,
    )
    resp.raise_for_status()
    data = resp.json()
    print(f"  Cleared: {data}")
    return data


def poll_alerts(base_url: str, token: str, timeout: int = 15) -> list:
    """Poll the alerts endpoint until we get results or timeout."""
    print("\n  Polling for alerts...")
    for i in range(timeout):
        try:
            resp = requests.get(
                f"{base_url}/api/v1/alerts",
                headers={"Authorization": f"Bearer {token}"},
                timeout=5,
            )
            if resp.status_code == 200:
                data = resp.json()
                # API returns {data: [...], total: N} (paginated)
                # or a plain list (legacy)
                if isinstance(data, list):
                    alerts = data
                elif isinstance(data, dict):
                    alerts = data.get("data", data.get("alerts", []))
                else:
                    alerts = []
                if alerts:
                    return alerts
        except requests.exceptions.ConnectionError:
            pass
        time.sleep(1)
        if (i + 1) % 5 == 0:
            print(f"    ... {i+1}s elapsed, still waiting")
    return []


def main() -> None:
    parser = argparse.ArgumentParser(description="Feed attack logs into SLAID Central")
    parser.add_argument("--url", default=CENTRAL_URL, help="Central server URL")
    parser.add_argument("--user", default=DEFAULT_USER, help="Username")
    parser.add_argument("--pass", dest="password", default=DEFAULT_PASS, help="Password")
    parser.add_argument("--scenario", default="full", choices=["full", "brute"], help="Scenario type")
    parser.add_argument("--custom", action="store_true", help="Send custom attack logs")
    parser.add_argument("--clear", action="store_true", help="Clear all logs and alerts")
    parser.add_argument("--no-wait", action="store_true", help="Skip polling for alerts")
    args = parser.parse_args()

    base_url = args.url.rstrip("/")
    print(f"SLAID Alert Feeder")
    print(f"  Target: {base_url}")
    print(f"  User:   {args.user}")

    print("\n[1/3] Logging in...")
    try:
        token = login(base_url, args.user, args.password)
    except requests.exceptions.ConnectionError:
        print(f"\n  ERROR: Cannot connect to {base_url}", file=sys.stderr)
        print("  Make sure the central server is running.", file=sys.stderr)
        sys.exit(1)

    if args.clear:
        print("\n[2/3] Clearing data...")
        clear_data(base_url, token)
        if not args.custom and args.scenario == "full":
            return
        if args.custom or args.scenario != "full":
            args.clear = False

    if args.clear:
        return

    print("\n[2/3] Feeding attack logs...")
    if args.custom:
        feed_custom(base_url, token)
    else:
        feed_scenario(base_url, token, args.scenario)

    if args.no_wait:
        print("\n  Done. Check the dashboard for alerts.")
        return

    alerts = poll_alerts(base_url, token)
    print(f"\n[3/3] Results: {len(alerts)} alert(s) generated")
    if alerts:
        by_severity = {}
        for a in alerts:
            sev = a.get("severity", "unknown")
            by_severity[sev] = by_severity.get(sev, 0) + 1
        print(f"\n  Severity breakdown:")
        for sev in ("critical", "high", "medium", "low"):
            if sev in by_severity:
                print(f"    {sev.upper():10s} {by_severity[sev]}")
        print(f"\n  Sample alerts:")
        for a in alerts[:5]:
            title = a.get("title", "No title")
            sev = a.get("severity", "?")
            aid = a.get("alert_id", "?")
            score = a.get("threat_score", 0)
            print(f"    [{sev:8s}] {aid}: {title} (score={score})")
        if len(alerts) > 5:
            print(f"    ... and {len(alerts) - 5} more")
        print(f"\n  Refresh your dashboard!")
    else:
        print("  No alerts detected. Check central server logs for errors.")


if __name__ == "__main__":
    main()