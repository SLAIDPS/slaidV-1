"""SLAID Config Management API."""
from __future__ import annotations
from fastapi import APIRouter, Request

router = APIRouter(tags=["config"])


@router.get("/api/v1/config")
async def get_config(request: Request):
    store = request.app.state.store
    config = await store.get_config()
    return config


@router.put("/api/v1/config")
async def update_config(request: Request):
    body = await request.json()
    store = request.app.state.store
    await store.set_config(body)
    return {"status": "updated", "config": body}