#!/usr/bin/env python3
"""Start SLAID Central server AND auto-feed demo alerts.

Usage:
    python scripts/start_with_alerts.py              # Start server + feed alerts
    python scripts/start_with_alerts.py --no-feed    # Start server only
    python scripts/start_with_alerts.py --port 9000  # Custom port
"""
import sys
import os
import argparse
import asyncio

# Ensure project root is on path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("SLAID_ALLOW_MEMORY_STORE", "true")

import uvicorn
from datetime import UTC, datetime


async def feed_demo_alerts(app):
    """Feed attack logs through the app's runtime queues."""
    queues = app.state.queues
    store = app.state.store
    now = datetime.now(UTC)
    base_ts = now.isoformat()
    agent_id = "demo-agent-01"
    total = 0

    def enqueue(log_type, log_data, batch_id):
        nonlocal total
        queues.rule_queue.put_nowait({
            "verified_agent_id": agent_id,
            "verified_campus": None,
            "received_at": now,
            "batch_id": batch_id,
            "timestamp": base_ts,
            "log_type": log_type,
            "log_data": log_data,
        })
        total += 1

    # Auth: SSH brute force (7 failed from same IP)
    for i in range(7):
        enqueue("auth", {
            "raw_message": f"sshd[{1234+i}]: Failed password for admin from 10.0.0.99 port 22 ssh2",
            "ip": "10.0.0.99", "status": "failed", "event": "ssh_login", "user": "admin",
        }, f"batch-auth-brute-{i}")

    # Auth: privilege escalation
    enqueue("auth", {
        "raw_message": "sudo: www-data : authentication failure; COMMAND=/bin/bash",
        "ip": "10.0.0.55", "status": "failed", "event": "sudo", "user": "www-data",
    }, "batch-auth-priv")

    # Web: SQL injection
    enqueue("web", {
        "raw_message": "GET /login.php?id=1 OR 1=1 HTTP/1.1",
        "ip": "10.0.0.200", "url": "/login.php?id=1 OR 1=1",
        "userAgent": "sqlmap/1.7", "port": 443,
    }, "batch-web-sqli")

    # Web: XSS
    enqueue("web", {
        "raw_message": "GET /search?q=<script>alert(document.cookie)</script> HTTP/1.1",
        "ip": "10.0.0.200", "url": "/search?q=<script>alert(document.cookie)</script>",
        "userAgent": "Mozilla/5.0", "port": 443,
    }, "batch-web-xss")

    # Web: directory traversal
    enqueue("web", {
        "raw_message": "GET /../../../../etc/passwd HTTP/1.1",
        "ip": "10.0.0.200", "url": "/../../../../etc/passwd",
        "userAgent": "nikto/2.1.6", "port": 80,
    }, "batch-web-trav")

    # Web: suspicious user agent
    enqueue("web", {
        "raw_message": "GET / HTTP/1.1",
        "ip": "10.0.0.201", "url": "/", "userAgent": "masscan/1.0", "port": 80,
    }, "batch-web-ua")

    # Web: port scanning (12 ports)
    for port in [22, 80, 443, 3306, 5432, 6379, 8080, 8443, 9090, 27017, 9200, 11211]:
        enqueue("web", {
            "raw_message": "GET / HTTP/1.1",
            "ip": "10.0.0.201", "url": "/", "userAgent": "nmap/7.94", "port": port,
        }, f"batch-web-scan-{port}")

    # Syslog: resource exhaustion + service failure
    enqueue("syslog", {
        "raw_message": "kernel: Out of memory: Killed process 1234 (java)",
        "message": "out of memory: killed process",
    }, "batch-sys-oom")
    enqueue("syslog", {
        "raw_message": "nginx: entered failed state",
        "message": "entered failed state",
    }, "batch-sys-fail")

    # Windows: failed login burst (6) + privilege escalation + suspicious service
    for i in range(6):
        enqueue("windows_event", {
            "raw_message": "EventID 4625: Failed login for Administrator from 192.168.50.99",
            "eventID": "4625", "ip": "192.168.50.99", "user": "Administrator",
        }, f"batch-win-login-{i}")
    enqueue("windows_event", {
        "raw_message": "EventID 4672: Special privileges assigned to LowLevelUser",
        "eventID": "4672", "user": "LowLevelUser",
    }, "batch-win-priv")
    enqueue("windows_event", {
        "raw_message": "EventID 7045: New service installed: RemoteAccessSvc",
        "eventID": "7045", "serviceName": "RemoteAccessSvc",
    }, "batch-win-svc")

    # Journal: sudo abuse (4) + SSH brute (6) + service crash
    for i in range(4):
        enqueue("journal", {
            "raw_message": "sudo: deployment : 3 incorrect password attempts; TTY=pts/0",
            "user": "deployment", "status": "failed", "process": "sudo",
        }, f"batch-j-sudo-{i}")
    for i in range(6):
        enqueue("journal", {
            "raw_message": f"sshd[{5000+i}]: Failed password for root from 10.0.0.150 port 22 ssh2",
            "user": "root", "status": "failed", "process": "sshd", "ip": "10.0.0.150",
        }, f"batch-j-ssh-{i}")
    enqueue("journal", {
        "raw_message": "docker.service: Main process exited, code=killed, status=9/KILL",
        "service": "docker.service", "process": "systemd",
    }, "batch-j-crash")

    print(f"  Fed {total} attack log entries into pipeline")

    # Wait for pipeline to process, then report
    await asyncio.sleep(3)
    alerts = await store.list_alerts()
    stats = await store.get_stats()
    print(f"  Alerts generated: {len(alerts)}")
    print(f"  Stats: {stats['total_logs']} logs, {stats['attack_count']} attacks, {stats['alerts_count']} active alerts")


async def main_async():
    parser = argparse.ArgumentParser(description="Start SLAID Central with demo alerts")
    parser.add_argument("--host", default="0.0.0.0", help="Bind host")
    parser.add_argument("--port", type=int, default=8443, help="Bind port")
    parser.add_argument("--no-feed", action="store_true", help="Don't feed demo alerts")
    args = parser.parse_args()

    from central.main import app

    # Give time for lifespan to complete (runtime starts in lifespan)
    await asyncio.sleep(2)

    if not args.no_feed:
        print("\n Feeding demo attack alerts...")
        await feed_demo_alerts(app)
        print("  Done! Refresh your dashboard to see alerts.\n")

    # Keep running
    try:
        while True:
            await asyncio.sleep(3600)
    except asyncio.CancelledError:
        pass


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--no-feed", action="store_true")
    args, _ = parser.parse_known_args()

    print(f"SLAID Central Server starting on {args.host}:{args.port}")
    print(f"  Memory store: {os.environ.get('SLAID_ALLOW_MEMORY_STORE', 'false')}")
    print(f"  Demo alerts: {'OFF' if args.no_feed else 'ON'}")

    import threading

    def run_feeder():
        asyncio.run(main_async())

    # Start the feeder in a background thread (after uvicorn starts the app)
    if not args.no_feed:
        t = threading.Thread(target=run_feeder, daemon=True)
        t.start()

    uvicorn.run(
        "central.main:app",
        host=args.host,
        port=args.port,
        reload=False,
        log_level="info",
    )