"""SLAID Agent Health Checker — Monitors heartbeats from agents."""
from __future__ import annotations
import asyncio
import logging
from datetime import datetime, timedelta, timezone
from typing import Any

from central.config import HEARTBEAT_GAP_SECONDS, HEALTH_CHECK_INTERVAL_SECONDS

log = logging.getLogger("slaid.central.health_checker")


class HealthChecker:
    """Periodically checks agent health based on heartbeat gaps."""

    def __init__(self, store: Any) -> None:
        self.store = store
        self._task: asyncio.Task | None = None

    async def start(self) -> None:
        self._task = asyncio.create_task(self._check_loop())

    async def stop(self) -> None:
        if self._task:
            self._task.cancel()

    async def _check_loop(self) -> None:
        while True:
            await asyncio.sleep(HEALTH_CHECK_INTERVAL_SECONDS)
            try:
                await self._check_agents()
            except Exception:
                log.exception("Health check failed")

    async def _check_agents(self) -> None:
        agents = await self.store.list_agents()
        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(seconds=HEARTBEAT_GAP_SECONDS)

        for agent in agents:
            agent_id = agent.get("agent_id", "")
            last_hb = agent.get("last_heartbeat")
            if not last_hb:
                continue

            if isinstance(last_hb, str):
                try:
                    last_hb = datetime.fromisoformat(last_hb)
                except ValueError:
                    continue

            current_status = agent.get("status", "online")
            if last_hb < cutoff and current_status not in ("offline", "revoked"):
                log.warning(
                    "Agent %s heartbeat gap detected (last: %s)",
                    agent_id,
                    last_hb.isoformat(),
                )
                await self.store.upsert_agent(agent_id, {"status": "offline"})
                await self.store.append_audit_event({
                    "actor_id": "system",
                    "actor_username": "health_checker",
                    "actor_ip": "127.0.0.1",
                    "action": "agent.offline",
                    "target_type": "agent",
                    "target_id": agent_id,
                    "before": {"status": "online", "last_heartbeat": str(last_hb)},
                    "after": {"status": "offline"},
                    "timestamp": now,
                })