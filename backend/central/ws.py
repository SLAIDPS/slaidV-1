"""SLAID WebSocket Event Bus."""
from __future__ import annotations
import asyncio
import json
import logging
from datetime import datetime, timezone
from typing import Any

log = logging.getLogger("slaid.central.ws")


class EventBus:
    def __init__(self) -> None:
        self.connections: set[Any] = set()
        self._history: list[dict] = []
        self._history_max = 200
        self._tick_task: asyncio.Task | None = None
        self._store: Any = None

    def attach_store(self, store: Any) -> None:
        self._store = store

    def publish(self, event_type: str, data: dict[str, Any]) -> None:
        payload = {"type": event_type, "data": data, "ts": datetime.now(timezone.utc).isoformat()}
        self._history.append(payload)
        if len(self._history) > self._history_max:
            self._history = self._history[-self._history_max:]
        dead = set()
        for ws in self.connections:
            try:
                if hasattr(ws, "put_nowait"):
                    ws.put_nowait(payload)
            except Exception:
                dead.add(ws)
        self.connections -= dead

    def subscribe(self, queue: Any) -> None:
        self.connections.add(queue)

    def unsubscribe(self, queue: Any) -> None:
        self.connections.discard(queue)

    def get_history(self) -> list[dict]:
        return list(self._history)

    async def start_tick_loop(self) -> None:
        async def tick():
            while True:
                await asyncio.sleep(10)
                try:
                    if self._store:
                        stats = await self._store.get_stats()
                        self.publish("stats.updated", stats)
                except Exception:
                    pass
        self._tick_task = asyncio.create_task(tick())

    async def stop_tick_loop(self) -> None:
        if self._tick_task:
            self._tick_task.cancel()