"""SLAID Agents API — List and manage agents."""
from __future__ import annotations
from fastapi import APIRouter, Request

router = APIRouter(tags=["agents"])


@router.get("/api/v1/agents")
async def list_agents(request: Request):
    store = request.app.state.store
    agents = await store.list_agents()
    return {"agents": agents, "count": len(agents)}