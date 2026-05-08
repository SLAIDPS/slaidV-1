"""SLAID Users API — CRUD user management."""
from __future__ import annotations
import logging
from datetime import datetime, timezone
from fastapi import APIRouter, HTTPException, Request
from central.auth import hash_password

router = APIRouter(tags=["users"])
log = logging.getLogger("slaid.central.api.users")


@router.get("/api/v1/users")
async def list_users(request: Request):
    store = request.app.state.store
    users = await store.list_users()
    return {"users": users, "count": len(users)}