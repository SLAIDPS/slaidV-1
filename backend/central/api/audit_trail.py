"""SLAID Audit Trail API — Read-only immutable action log."""
from __future__ import annotations
from fastapi import APIRouter, Request

router = APIRouter(tags=["audit"])


@router.get("/api/v1/audit")
async def list_audit_events(request: Request, limit: int = 500):
    store = request.app.state.store
    events = await store.list_audit_events()
    return {"events": events[:limit], "count": len(events)}