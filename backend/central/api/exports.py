"""Data export endpoints."""
from __future__ import annotations
from fastapi import APIRouter, Request

router = APIRouter(tags=["exports"])


@router.post("/api/v1/export/{resource}")
async def create_export(resource: str, request: Request):
    body = await request.json()
    fmt = body.get("format", "json")
    return {"status": "queued", "resource": resource, "format": fmt}
