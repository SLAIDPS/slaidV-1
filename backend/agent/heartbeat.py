"""SLAID Agent — Heartbeat builder utility."""
from __future__ import annotations
import time


def build_heartbeat(agent_id: str, log_offsets: dict, startup_time: float) -> dict:
    return {
        "agent_id": agent_id,
        "timestamp": time.time(),
        "uptime_seconds": int(time.time() - startup_time),
        "log_offsets": log_offsets,
    }