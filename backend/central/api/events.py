"""
SLAID HIDS — Events API
Accepts raw log lines, runs them through the rule engine,
and stores generated alerts in the central store.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

from central.detection import init_engine, process_logs

log = logging.getLogger("slaid.api.events")

router = APIRouter(prefix="/api/v1/events", tags=["events"])


class LogBatch(BaseModel):
    log_type: str
    lines: list[str]
    agent_id: Optional[str] = "unknown"


@router.post("")
async def ingest_logs(batch: LogBatch, request: Request):
    """Feed a batch of log lines through the detection engine."""
    if batch.log_type not in ("auth", "os", "app", "database", "web"):
        raise HTTPException(400, f"Invalid log_type: {batch.log_type}")

    store = request.app.state.store

    # Run through parsers + rule engine
    new_alerts = process_logs(batch.log_type, batch.lines, batch.agent_id)

    # Store each alert into the existing central store
    for alert_dict in new_alerts:
        await store.store_alert({
            "title": alert_dict.get("rule_name", "Unknown"),
            "description": alert_dict.get("description", ""),
            "severity": alert_dict.get("severity", "medium"),
            "status": "open",
            "agent_id": alert_dict.get("agent_id", "unknown"),
            "source_ip": alert_dict.get("source_ip", ""),
            "log_type": alert_dict.get("log_type", ""),
            "rule_id": alert_dict.get("rule_id", ""),
            "tags": alert_dict.get("tags", []),
            "raw_log": alert_dict.get("raw_log", ""),
            "event_type": alert_dict.get("event_type", ""),
            "threat_score": 0.8 if alert_dict.get("severity") == "critical" else 0.5,
            "created_at": datetime.now(timezone.utc),
            "assigned_to": None,
            "notes": None,
        })

    return {
        "status": "processed",
        "lines_received": len(batch.lines),
        "alerts_generated": len(new_alerts),
        "total_stored_alerts": len(store.alerts),
    }


@router.post("/clear")
async def clear_alerts(request: Request):
    """Clear all stored alerts (for testing)."""
    await request.app.state.store.clear_logs()
    return {"status": "all_alerts_cleared"}