"""
User management routes - Admin only.
All endpoints require a valid JWT with role='admin'.
"""
import hashlib
import uuid
from datetime import datetime
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel


router = APIRouter(prefix="/api/v1/users", tags=["users"])


# ---------------------------------------------------------------------------
# In-memory user store (mirrors what the auth module uses for dev mode)
# ---------------------------------------------------------------------------
_users_db: dict = {}


def _hash_password(password: str) -> str:
    return hashlib.sha256(password.encode()).hexdigest()


def _init_default_users():
    """Seed the store if empty."""
    if not _users_db:
        _users_db["usr-001"] = {
            "id": "usr-001",
            "username": "admin",
            "password_hash": _hash_password("admin123"),
            "role": "admin",
            "is_active": True,
            "created_at": datetime.utcnow().isoformat(),
        }


_init_default_users()


# ---------------------------------------------------------------------------
# Schemas
# ---------------------------------------------------------------------------
class UserCreate(BaseModel):
    username: str
    password: str
    role: str = "secops"


class UserUpdate(BaseModel):
    role: Optional[str] = None
    is_active: Optional[bool] = None


class PasswordReset(BaseModel):
    password: str


class UserResponse(BaseModel):
    id: str
    username: str
    role: str
    is_active: bool
    created_at: str
    last_login: Optional[str] = None


# ---------------------------------------------------------------------------
# Admin dependency
# ---------------------------------------------------------------------------
async def require_admin(request: Request) -> dict:
    """Extract and verify JWT, ensure role is admin."""
    import json, jwt  # noqa – jwt imported here to match existing auth style

    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing token")

    token = auth_header.split("Bearer ", 1)[1]

    try:
        # Try to use the same secret as the auth module
        import os
        secret = os.getenv("SLAID_JWT_SECRET", "slaid-default-secret-change-me")
        payload = jwt.decode(token, secret, algorithms=["HS256"])
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid or expired token")

    if payload.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin access required")

    return payload


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
@router.get("", response_model=List[UserResponse])
async def list_users(admin: dict = Depends(require_admin)):
    """List all users. Admin only."""
    return [
        UserResponse(
            id=u["id"],
            username=u["username"],
            role=u["role"],
            is_active=u["is_active"],
            created_at=u["created_at"],
        )
        for u in _users_db.values()
    ]


@router.post("", response_model=UserResponse, status_code=201)
async def create_user(body: UserCreate, admin: dict = Depends(require_admin)):
    """Create a new user. Admin only."""
    if len(body.username) < 3:
        raise HTTPException(status_code=400, detail="Username must be at least 3 characters")
    if len(body.password) < 6:
        raise HTTPException(status_code=400, detail="Password must be at least 6 characters")
    if body.role not in ("admin", "secops"):
        raise HTTPException(status_code=400, detail="Role must be 'admin' or 'secops'")

    for u in _users_db.values():
        if u["username"].lower() == body.username.lower():
            raise HTTPException(status_code=409, detail="Username already exists")

    user_id = f"usr-{uuid.uuid4().hex[:8]}"
    _users_db[user_id] = {
        "id": user_id,
        "username": body.username,
        "password_hash": _hash_password(body.password),
        "role": body.role,
        "is_active": True,
        "created_at": datetime.utcnow().isoformat(),
    }

    return UserResponse(**_users_db[user_id])


@router.put("/{user_id}", response_model=UserResponse)
async def update_user(user_id: str, body: UserUpdate, admin: dict = Depends(require_admin)):
    """Update a user's role or active status. Admin only."""
    if user_id not in _users_db:
        raise HTTPException(status_code=404, detail="User not found")

    target = _users_db[user_id]

    if body.role is not None:
        if body.role not in ("admin", "secops"):
            raise HTTPException(status_code=400, detail="Invalid role")
        if target["username"] == admin.get("username") and target["role"] == "admin" and body.role != "admin":
            raise HTTPException(status_code=400, detail="Cannot change your own admin role")

    if body.role is not None:
        target["role"] = body.role
    if body.is_active is not None:
        target["is_active"] = body.is_active

    return UserResponse(
        id=target["id"],
        username=target["username"],
        role=target["role"],
        is_active=target["is_active"],
        created_at=target["created_at"],
    )


@router.put("/{user_id}/password")
async def reset_password(user_id: str, body: PasswordReset, admin: dict = Depends(require_admin)):
    """Reset a user's password. Admin only."""
    if user_id not in _users_db:
        raise HTTPException(status_code=404, detail="User not found")
    if len(body.password) < 6:
        raise HTTPException(status_code=400, detail="Password must be at least 6 characters")

    _users_db[user_id]["password_hash"] = _hash_password(body.password)
    return {"message": f"Password updated for {_users_db[user_id]['username']}"}


@router.delete("/{user_id}")
async def delete_user(user_id: str, admin: dict = Depends(require_admin)):
    """Delete a user. Admin only."""
    if user_id not in _users_db:
        raise HTTPException(status_code=404, detail="User not found")

    target = _users_db[user_id]
    if target["username"] == admin.get("username"):
        raise HTTPException(status_code=400, detail="Cannot delete your own account")

    admin_count = sum(1 for u in _users_db.values() if u["role"] == "admin")
    if target["role"] == "admin" and admin_count <= 1:
        raise HTTPException(status_code=400, detail="Cannot delete the last admin")

    username = target["username"]
    del _users_db[user_id]
    return {"message": f"User '{username}' deleted"}