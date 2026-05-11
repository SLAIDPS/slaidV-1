"""Statistics endpoint."""
from __future__ import annotations
from fastapi import APIRouter, Request

router = APIRouter(tags=["stats"])


@router.get("/api/v1/stats")
async def get_stats(request: Request):
    store = request.app.state.store
    return await store.get_stats()


@router.get("/api/v1/metrics/system")
async def get_system_metrics(request: Request):
    store = request.app.state.store
    return await store.get_stats()


@router.get("/api/v1/metrics/realtime")
async def get_realtime_metrics(request: Request):
    store = request.app.state.store
    traffic = await store.get_traffic_stats(15)
    return {"traffic": traffic}
