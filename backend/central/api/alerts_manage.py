"""Alert management endpoints — ack, escalate, assign."""
from __future__ import annotations
from fastapi import APIRouter, Request

router = APIRouter(tags=["alerts-manage"])


@router.post("/api/v1/alerts/{alert_id}/ack")
async def acknowledge_alert(alert_id: str, request: Request):
    store = request.app.state.store
    result = await store.update_alert(alert_id, "acknowledged", None, "api_user")
    if not result:
        from fastapi import HTTPException
        raise HTTPException(status_code=404, detail="Alert not found")
    return result


@router.post("/api/v1/alerts/{alert_id}/escalate")
async def escalate_alert(alert_id: str, request: Request):
    store = request.app.state.store
    result = await store.update_alert(alert_id, "escalated", None, "api_user")
    if not result:
        from fastapi import HTTPException
        raise HTTPException(status_code=404, detail="Alert not found")
    return result


@router.post("/api/v1/alerts/{alert_id}/resolve")
async def resolve_alert(alert_id: str, request: Request):
    store = request.app.state.store
    body = await request.json()
    notes = body.get("notes")
    result = await store.update_alert(alert_id, "resolved", notes, "api_user")
    if not result:
        from fastapi import HTTPException
        raise HTTPException(status_code=404, detail="Alert not found")
    return result
