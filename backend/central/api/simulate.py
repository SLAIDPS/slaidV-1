"""Simulation / demo endpoint – feeds logs directly into the runtime
pipeline without HMAC or client-certificate requirements.

Only available when SLAID_ALLOW_MEMORY_STORE=true (dev/test mode).
Requires a valid JWT bearer token with any role.
"""
from __future__ import annotations

import logging
import uuid
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request

from central.config import ALLOW_MEMORY_STORE
from central.middleware.rbac import get_current_user

log = logging.getLogger("slaid.central.api.simulate")

router = APIRouter(prefix="/api/v1/simulate", tags=["simulate"])


# ------------------------------------------------------------------
# Helpers
# ------------------------------------------------------------------

def _require_memory_store() -> None:
    if not ALLOW_MEMORY_STORE:
        raise HTTPException(
            status_code=403,
            detail="Simulation endpoints are only available with SLAID_ALLOW_MEMORY_STORE=true",
        )


def _enqueue_logs(request: Request, logs: list[dict[str, Any]], agent_id: str) -> int:
    """Put each log dict directly into the rule_queue (bypassing HMAC / cert / schema)."""
    queues = request.app.state.queues
    received_at = datetime.now(UTC)
    count = 0
    for entry in logs:
        # Build the same document shape that the normal ingestion path produces
        document: dict[str, Any] = {
            "verified_agent_id": agent_id,
            "verified_campus": entry.get("campus"),
            "received_at": received_at,
            "batch_id": uuid.uuid4().hex,
            "timestamp": entry.get("timestamp", received_at.isoformat()),
            "log_type": entry.get("log_type", "auth"),
            "log_data": entry,  # raw fields stay in log_data for rule_engine merge
        }
        try:
            queues.rule_queue.put_nowait(document)
            count += 1
        except Exception:
            log.exception("Failed to enqueue simulated log: %s", entry.get("raw_message", "")[:120])
    return count


# ------------------------------------------------------------------
# Endpoints
# ------------------------------------------------------------------

@router.post("/ingest")
async def simulate_ingest(
    payload: dict[str, Any],
    request: Request,
    _user=Depends(get_current_user),
):
    """Feed a batch of raw log entries through the full detection pipeline.

    Request body (JSON):
    ```json
    {
        "agent_id": "test-agent-01",
        "logs": [
            {
                "log_type": "auth",
                "timestamp": "2026-05-08T20:00:00Z",
                "raw_message": "Failed password for root from 10.0.0.99",
                "ip": "10.0.0.99",
                "status": "failed",
                "event": "ssh_auth",
                "user": "root"
            }
        ]
    }
    ```
    """
    _require_memory_store()

    agent_id = payload.get("agent_id", "simulated-agent")
    logs = payload.get("logs")
    if not isinstance(logs, list) or not logs:
        raise HTTPException(status_code=400, detail="'logs' must be a non-empty list")

    queued = _enqueue_logs(request, logs, agent_id)
    log.info(
        "Simulation ingest: agent=%s queued=%d/%d by user=%s",
        agent_id, queued, len(logs), _user.get("username"),
    )
    return {"status": "accepted", "queued": queued, "agent_id": agent_id}


@router.post("/attack-scenario")
async def simulate_attack_scenario(
    request: Request,
    payload: dict[str, Any] | None = None,
    _user=Depends(get_current_user),
):
    """Feed a comprehensive pre-built attack scenario that triggers multiple rule types."""
    _require_memory_store()

    agent_id = (payload or {}).get("agent_id", "demo-agent-01")
    now = datetime.now(UTC)
    base_ts = now.isoformat()

    logs: list[dict[str, Any]] = []

    # --- Auth: SSH brute force (7 failed logins from same IP within 60s) ---
    for i in range(7):
        logs.append({
            "log_type": "auth",
            "timestamp": base_ts,
            "raw_message": f"sshd[{1234+i}]: Failed password for admin from 10.0.0.99 port 22 ssh2",
            "ip": "10.0.0.99",
            "status": "failed",
            "event": "ssh_login",
            "user": "admin",
        })

    # --- Auth: privilege escalation ---
    logs.append({
        "log_type": "auth",
        "timestamp": base_ts,
        "raw_message": "sudo: www-data : authentication failure; logname= uid=33 euid=0 tty= ; COMMAND=/bin/bash",
        "ip": "10.0.0.55",
        "status": "failed",
        "event": "sudo",
        "user": "www-data",
    })

    # --- Web: SQL injection ---
    logs.append({
        "log_type": "web",
        "timestamp": base_ts,
        "raw_message": 'GET /login.php?id=1 OR 1=1 HTTP/1.1',
        "ip": "10.0.0.200",
        "url": "/login.php?id=1 OR 1=1",
        "userAgent": "Mozilla/5.0 (compatible; sqlmap/1.7)",
        "port": 443,
    })

    # --- Web: XSS attempt ---
    logs.append({
        "log_type": "web",
        "timestamp": base_ts,
        "raw_message": 'GET /search?q=<script>alert(document.cookie)</script> HTTP/1.1',
        "ip": "10.0.0.200",
        "url": "/search?q=<script>alert(document.cookie)</script>",
        "userAgent": "Mozilla/5.0 (X11; Linux x86_64)",
        "port": 443,
    })

    # --- Web: directory traversal ---
    logs.append({
        "log_type": "web",
        "timestamp": base_ts,
        "raw_message": "GET /../../../../etc/passwd HTTP/1.1",
        "ip": "10.0.0.200",
        "url": "/../../../../etc/passwd",
        "userAgent": "nikto/2.1.6",
        "port": 443,
    })

    # --- Web: suspicious user agent (port scan tool) ---
    logs.append({
        "log_type": "web",
        "timestamp": base_ts,
        "raw_message": "GET / HTTP/1.1",
        "ip": "10.0.0.201",
        "url": "/",
        "userAgent": "masscan/1.0",
        "port": 80,
    })

    # --- Web: port scanning (10 distinct ports from same IP) ---
    for port in [22, 80, 443, 3306, 5432, 6379, 8080, 8443, 9090, 27017]:
        logs.append({
            "log_type": "web",
            "timestamp": base_ts,
            "raw_message": "GET / HTTP/1.1",
            "ip": "10.0.0.201",
            "url": "/",
            "userAgent": "nmap/7.94",
            "port": port,
        })

    # --- Syslog: resource exhaustion ---
    logs.append({
        "log_type": "syslog",
        "timestamp": base_ts,
        "raw_message": "kernel: Out of memory: Killed process 1234 (java) total-vm:2048000kB",
        "message": "out of memory: killed process 1234",
        "ip": None,
    })

    # --- Syslog: service failure ---
    logs.append({
        "log_type": "syslog",
        "timestamp": base_ts,
        "raw_message": "nginx: entered failed state",
        "message": "entered failed state",
        "ip": None,
    })

    # --- Windows Event: failed login burst (6 failed logins) ---
    for i in range(6):
        logs.append({
            "log_type": "windows_event",
            "timestamp": base_ts,
            "raw_message": f"EventID 4625: Failed login for user Administrator from 192.168.50.99",
            "eventID": "4625",
            "ip": "192.168.50.99",
            "user": "Administrator",
        })

    # --- Windows Event: privilege escalation ---
    logs.append({
        "log_type": "windows_event",
        "timestamp": base_ts,
        "raw_message": "EventID 4672: Special privileges assigned to logon: LowLevelUser",
        "eventID": "4672",
        "user": "LowLevelUser",
    })

    # --- Windows Event: suspicious service creation ---
    logs.append({
        "log_type": "windows_event",
        "timestamp": base_ts,
        "raw_message": "EventID 7045: New service installed: RemoteAccessSvc",
        "eventID": "7045",
        "serviceName": "RemoteAccessSvc",
    })

    # --- Journal: sudo abuse (4 failed sudo attempts) ---
    for i in range(4):
        logs.append({
            "log_type": "journal",
            "timestamp": base_ts,
            "raw_message": f"sudo: deployment : 3 incorrect password attempts; TTY=pts/0 ; PWD=/home/deployment",
            "user": "deployment",
            "status": "failed",
            "process": "sudo",
        })

    # --- Journal: SSH brute force from journal (6 failed) ---
    for i in range(6):
        logs.append({
            "log_type": "journal",
            "timestamp": base_ts,
            "raw_message": f"sshd[{5000+i}]: Failed password for root from 10.0.0.150 port 22 ssh2",
            "user": "root",
            "status": "failed",
            "process": "sshd",
            "ip": "10.0.0.150",
        })

    # --- Journal: service crash ---
    logs.append({
        "log_type": "journal",
        "timestamp": base_ts,
        "raw_message": "docker.service: Main process exited, code=killed, status=9/KILL",
        "service": "docker.service",
        "process": "systemd",
    })

    queued = _enqueue_logs(request, logs, agent_id)
    log.info(
        "Attack scenario: agent=%s queued=%d logs by user=%s",
        agent_id, queued, _user.get("username"),
    )
    return {
        "status": "accepted",
        "queued": queued,
        "agent_id": agent_id,
        "scenario": "full_attack_suite",
    }


@router.post("/clear")
async def simulate_clear(
    request: Request,
    _user=Depends(get_current_user),
):
    """Clear all logs and alerts from the in-memory store (for re-running demos)."""
    _require_memory_store()
    cleared = await request.app.state.store.clear_logs()
    request.app.state.events.publish("logs.cleared", cleared)
    request.app.state.events.publish("stats.updated", await request.app.state.store.get_stats())
    log.info("Simulation clear by user=%s: %s", _user.get("username"), cleared)
    return cleared