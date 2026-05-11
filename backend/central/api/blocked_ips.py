"""Blocked IP management endpoints."""
from __future__ import annotations
from datetime import datetime, timezone
from fastapi import APIRouter, HTTPException, Request

router = APIRouter(tags=["blocked-ips"])


@router.get("/api/v1/blocked-ips")
async def list_blocked_ips(request: Request):
    store = request.app.state.store
    ips = await store.list_blocked_ips()
    return {"blocked_ips": ips, "count": len(ips)}


@router.post("/api/v1/blocked-ips")
async def block_ip(request: Request):
    body = await request.json()
    ip = body.get("ip")
    reason = body.get("reason", "Manual block")
    if not ip:
        raise HTTPException(status_code=400, detail="Missing ip")
    result = await store.create_blocked_ip({
        "ip": ip, "reason": reason, "source": "manual",
        "status": "active", "blocked_at": datetime.now(timezone.utc),
    })
    return result


@router.delete("/api/v1/blocked-ips/{ip}")
async def unblock_ip(ip: str, request: Request):
    store = request.app.state.store
    result = await store.remove_blocked_ip(ip, "api_user", "Manual unblock")
    if not result:
        raise HTTPException(status_code=404, detail="IP not found or already released")
    return result
