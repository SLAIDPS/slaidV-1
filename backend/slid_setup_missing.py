#"""
#SLAID missing files generator.
#Run this ONCE from your backend/ folder:
    #cd C:\Users\HP\Desktop\SLAID\backend
    #python slid_setup_missing.py
#"""
import os

BASE = os.path.dirname(os.path.abspath(__file__))
API_DIR = os.path.join(BASE, "central", "api")
MID_DIR = os.path.join(BASE, "central", "middleware")

os.makedirs(API_DIR, exist_ok=True)
os.makedirs(MID_DIR, exist_ok=True)

# ------------------------------------------------------------------ 
# 1. central/middleware/rbac.py  (needed by simulate.py)
# ------------------------------------------------------------------ 
rbac = '''"""RBAC middleware — JWT-based user extraction for FastAPI Depends()."""
from __future__ import annotations

from fastapi import Depends, HTTPException, Request

from central.auth import verify_jwt_token
from central.config import JWT_SECRET, JWT_ALGORITHM


async def get_current_user(request: Request):
    """Extract and validate the JWT from the Authorization header.
    
    Returns a dict like {"sub": "...", "username": "...", "role": "..."}.
    Raises 401 if the token is missing or invalid.
    """
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing or invalid bearer token")
    
    token = auth_header[len("Bearer "):]
    payload = verify_jwt_token(token, JWT_SECRET, JWT_ALGORITHM)
    if payload is None:
        raise HTTPException(status_code=401, detail="Invalid or expired token")
    
    return payload
'''

# ------------------------------------------------------------------ 
# 2-9. Eight missing API stubs
# ------------------------------------------------------------------ 

alerts_manage = '''"""Alert management endpoints — ack, escalate, assign."""
from __future__ import annotations
from fastapi import APIRouter, Request

router = APIRouter(tags=["alerts-manage"])


@router.post("/api/v1/alerts/{alert_id}/ack")
async def acknowledge_alert(alert_id: str, request: Request):
    store = request.app.state.store
    result = await store.update_alert(alert_id, "acknowledged", None, "api_user")
    if not result:
        from fastapi import HTTPException
        raise HTTPException(status_code=404, detail="Alert not found")
    return result


@router.post("/api/v1/alerts/{alert_id}/escalate")
async def escalate_alert(alert_id: str, request: Request):
    store = request.app.state.store
    result = await store.update_alert(alert_id, "escalated", None, "api_user")
    if not result:
        from fastapi import HTTPException
        raise HTTPException(status_code=404, detail="Alert not found")
    return result


@router.post("/api/v1/alerts/{alert_id}/resolve")
async def resolve_alert(alert_id: str, request: Request):
    store = request.app.state.store
    body = await request.json()
    notes = body.get("notes")
    result = await store.update_alert(alert_id, "resolved", notes, "api_user")
    if not result:
        from fastapi import HTTPException
        raise HTTPException(status_code=404, detail="Alert not found")
    return result
'''

ai = '''"""AI assistant endpoint."""
from __future__ import annotations
from fastapi import APIRouter, Request

router = APIRouter(tags=["ai"])


@router.post("/api/v1/ai/chat")
async def ai_chat(request: Request):
    body = await request.json()
    message = body.get("message", "")
    return {
        "response": f"AI analysis of: {message[:100]}",
        "source": "stub",
    }
'''

blocked_ips = '''"""Blocked IP management endpoints."""
from __future__ import annotations
from datetime import datetime, timezone
from fastapi import APIRouter, HTTPException, Request

router = APIRouter(tags=["blocked-ips"])


@router.get("/api/v1/blocked-ips")
async def list_blocked_ips(request: Request):
    store = request.app.state.store
    ips = await store.list_blocked_ips()
    return {"blocked_ips": ips, "count": len(ips)}


@router.post("/api/v1/blocked-ips")
async def block_ip(request: Request):
    body = await request.json()
    ip = body.get("ip")
    reason = body.get("reason", "Manual block")
    if not ip:
        raise HTTPException(status_code=400, detail="Missing ip")
    result = await store.create_blocked_ip({
        "ip": ip, "reason": reason, "source": "manual",
        "status": "active", "blocked_at": datetime.now(timezone.utc),
    })
    return result


@router.delete("/api/v1/blocked-ips/{ip}")
async def unblock_ip(ip: str, request: Request):
    store = request.app.state.store
    result = await store.remove_blocked_ip(ip, "api_user", "Manual unblock")
    if not result:
        raise HTTPException(status_code=404, detail="IP not found or already released")
    return result
'''

exports = '''"""Data export endpoints."""
from __future__ import annotations
from fastapi import APIRouter, Request

router = APIRouter(tags=["exports"])


@router.post("/api/v1/export/{resource}")
async def create_export(resource: str, request: Request):
    body = await request.json()
    fmt = body.get("format", "json")
    return {"status": "queued", "resource": resource, "format": fmt}
'''

ml_model = '''"""ML model information endpoint."""
from __future__ import annotations
from fastapi import APIRouter, Request

router = APIRouter(tags=["ml-model"])


@router.get("/api/v1/ml-model")
async def get_ml_model_info(request: Request):
    ml = request.app.state.runtime.ml_engine
    health = ml.get_health_report() if hasattr(ml, "get_health_report") else {"status": "unknown"}
    return {
        "model_type": "LSTM Autoencoder + GBM",
        "health": health,
    }
'''

network = '''"""Network settings endpoint."""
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
'''

stats = '''"""Statistics endpoint."""
from __future__ import annotations
from fastapi import APIRouter, Request

router = APIRouter(tags=["stats"])


@router.get("/api/v1/stats")
async def get_stats(request: Request):
    store = request.app.state.store
    return await store.get_stats()


@router.get("/api/v1/metrics/system")
async def get_system_metrics(request: Request):
    store = request.app.state.store
    return await store.get_stats()


@router.get("/api/v1/metrics/realtime")
async def get_realtime_metrics(request: Request):
    store = request.app.state.store
    traffic = await store.get_traffic_stats(15)
    return {"traffic": traffic}
'''

ws = '''"""WebSocket endpoint for real-time event streaming."""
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
'''

# ------------------------------------------------------------------ 
# Write all files
# ------------------------------------------------------------------ 

files = {
    os.path.join(MID_DIR, "rbac.py"): rbac,
    os.path.join(API_DIR, "alerts_manage.py"): alerts_manage,
    os.path.join(API_DIR, "ai.py"): ai,
    os.path.join(API_DIR, "blocked_ips.py"): blocked_ips,
    os.path.join(API_DIR, "exports.py"): exports,
    os.path.join(API_DIR, "ml_model.py"): ml_model,
    os.path.join(API_DIR, "network.py"): network,
    os.path.join(API_DIR, "stats.py"): stats,
    os.path.join(API_DIR, "ws.py"): ws,
}

created = 0
skipped = 0
for path, content in files.items():
    if os.path.exists(path):
        skipped += 1
        print(f"  SKIP (already exists): {path}")
    else:
        with open(path, "w", encoding="utf-8") as f:
            f.write(content)
        created += 1
        print(f"  CREATED: {path}")

print(f"\nDone! Created {created} files, skipped {skipped} existing files.")
print(f"\nYou can now run the server:")
print(f"  cd C:\\Users\\HP\\Desktop\\SLAID\\backend")
print(f"  set SLAID_ALLOW_MEMORY_STORE=true")
print(f"  python -m central.main")