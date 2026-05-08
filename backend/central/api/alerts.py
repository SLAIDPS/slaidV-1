"""SLAID Alerts API — List, update, manage alerts."""
from __future__ import annotations
import logging
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request

log = logging.getLogger("slaid.central.api.alerts")
router = APIRouter(tags=["alerts"])


@router.get("/api/v1/alerts")
async def list_alerts(
    request: Request,
    status: str = Query(None),
    severity: str = Query(None),
    agent_id: str = Query(None),
    assigned_to: str = Query(None),
    from_time: str = Query(None),
    to_time: str = Query(None),
    query: str = Query(None),
    limit: int = Query(200),
):
    store = request.app.state.store
    ft = datetime.fromisoformat(from_time) if from_time else None
    tt = datetime.fromisoformat(to_time) if to_time else None
    alerts = await store.list_alerts(
        status=status, severity=severity, agent_id=agent_id,
        assigned_to=assigned_to, from_time=ft, to_time=tt,
        query=query, limit=limit,
    )
    return {"alerts": alerts, "count": len(alerts)}


@router.patch("/api/v1/alerts/{alert_id}")
async def update_alert(alert_id: str, request: Request):
    body = await request.json()
    status = body.get("status")
    notes = body.get("notes")

    if not status:
        raise HTTPException(status_code=400, detail="Missing status")

    store = request.app.state.store
    actor = body.get("actor", "unknown")

    result = await store.update_alert(alert_id, status, notes, actor)
    if not result:
        raise HTTPException(status_code=404, detail="Alert not found")

    await store.append_audit_event({
        "actor_id": actor, "actor_username": actor,
        "actor_ip": request.client.host if request.client else "unknown",
        "action": f"alert.{status}", "target_type": "alert",
        "target_id": alert_id, "before": {"status": result.get("status")},
        "after": {"status": status, "notes": notes},
        "timestamp": datetime.now(timezone.utc),
    })

    return result