"""WebSocket endpoint for real-time event streaming."""
from __future__ import annotations
import asyncio
import json
import logging

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

log = logging.getLogger("slaid.central.api.ws")
router = APIRouter(tags=["websocket"])


@router.websocket("/ws/events")
async def ws_events(websocket: WebSocket):
    await websocket.accept()
    queue: asyncio.Queue = asyncio.Queue()
    bus = None

    try:
        # Get the event bus from app state (available after app startup)
        from starlette.datastructures import State
        # We need to access app.state; get it from the connection scope
        app = websocket.app
        bus = app.state.events
        bus.subscribe(queue)

        while True:
            event = await queue.get()
            await websocket.send_json(event)
    except WebSocketDisconnect:
        log.info("WebSocket client disconnected")
    except Exception:
        log.exception("WebSocket error")
    finally:
        if bus:
            bus.unsubscribe(queue)
