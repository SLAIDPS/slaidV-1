"""SLAID Pydantic Schemas — Request/response models."""
from __future__ import annotations
from datetime import datetime
from typing import Any, Optional


class LoginRequest:
    username: str
    password: str


class AgentHeartbeat:
    agent_id: str
    timestamp: float
    uptime_seconds: int
    log_offsets: dict[str, int]