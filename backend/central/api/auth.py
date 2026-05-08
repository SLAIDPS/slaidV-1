"""SLAID Auth API — Login, token refresh."""
from __future__ import annotations
import logging
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, HTTPException, Request

from central.auth import verify_password, create_jwt_token
from central.config import JWT_SECRET, JWT_ALGORITHM, JWT_EXPIRE_MINUTES

log = logging.getLogger("slaid.central.api.auth")
router = APIRouter(tags=["auth"])


@router.post("/api/v1/auth/login")
async def login(request: Request):
    body = await request.json()
    username = body.get("username", "")
    password = body.get("password", "")

    if not username or not password:
        raise HTTPException(status_code=400, detail="Missing username or password")

    store = request.app.state.store
    user = await store.get_user_by_username(username)

    if not user or not user.get("is_active", False):
        raise HTTPException(status_code=401, detail="Invalid credentials")

    if not verify_password(password, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid credentials")

    token = create_jwt_token(
        user["user_id"], username, user["role"],
        JWT_SECRET, JWT_ALGORITHM, JWT_EXPIRE_MINUTES,
    )

    await store.update_user(username, {"last_login": datetime.now(timezone.utc).isoformat()})

    await store.append_audit_event({
        "actor_id": user["user_id"],
        "actor_username": username,
        "actor_ip": request.client.host if request.client else "unknown",
        "action": "login",
        "target_type": "user",
        "target_id": username,
        "before": {},
        "after": {"status": "success"},
        "timestamp": datetime.now(timezone.utc),
    })

    return {
        "token": token,
        "token_type": "bearer",
        "expires_in": JWT_EXPIRE_MINUTES * 60,
        "user": {
            "user_id": user["user_id"],
            "username": user["username"],
            "role": user["role"],
            "full_name": user.get("full_name", ""),
        },
    }