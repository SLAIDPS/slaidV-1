"""SLAID Commands API — Push actions to agents."""
from __future__ import annotations
import logging
from datetime import datetime, timezone
from fastapi import APIRouter, Request

log = logging.getLogger("slaid.central.api.commands")
router = APIRouter(tags=["commands"])


@router.get("/api/v1/commands")
async def list_commands(request: Request, agent_id: str = None, status: str = None):
    store = request.app.state.store
    commands = await store.list_commands(agent_id=agent_id, status=status)
    return {"commands": commands, "count": len(commands)}