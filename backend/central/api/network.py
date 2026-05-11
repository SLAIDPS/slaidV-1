"""Network settings endpoint."""
from __future__ import annotations
from fastapi import APIRouter, Request

router = APIRouter(tags=["network"])


@router.get("/api/v1/network")
async def get_network_settings(request: Request):
    return {
        "settings": {
            "allowed_networks": ["0.0.0.0/0"],
            "blocked_networks": [],
        }
    }
