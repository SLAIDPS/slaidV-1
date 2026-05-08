"""SLAID Health API — System health checks."""
from __future__ import annotations
from fastapi import APIRouter, Request

router = APIRouter(tags=["health"])


@router.get("/api/v1/health")
async def health(request: Request):
    queues = request.app.state.queues
    ml_health = request.app.state.runtime.ml_engine.get_health_report()
    return {
        "status": "ok",
        "queues": queues.snapshot(),
        "ml_engine": ml_health,
    }