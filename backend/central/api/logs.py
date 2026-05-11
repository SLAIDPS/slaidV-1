"""SLAID Logs API — Agent log ingestion endpoint."""
from __future__ import annotations
import hashlib
import hmac as hmac_mod
import json
import logging
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from central.parsers import PARSERS

log = logging.getLogger("slaid.central.api.logs")
router = APIRouter(tags=["ingestion"])


@router.post("/api/v1/logs")
async def ingest_logs(request: Request):
    """Ingest log batch from agent. Validates HMAC, checks batch replay, parses raw lines, routes to queues."""
    body = await request.body()
    try:
        payload = json.loads(body)
    except json.JSONDecodeError:
        return JSONResponse(content={"error": "invalid JSON"}, status_code=400)

    agent_id = request.headers.get("X-Agent-ID", payload.get("agent_id", ""))
    batch_id = payload.get("batch_id", "")
    logs = payload.get("logs", [])
    hmac_sig = request.headers.get("X-HMAC-SHA256", "")

    if not agent_id or not logs:
        return JSONResponse(content={"error": "missing agent_id or logs"}, status_code=400)

    store = request.app.state.store
    config = await store.get_config()
    hmac_secret = config.get("hmac_secret", "") or getattr(
        request.app.state.runtime.rule_engine, "stats", {}
    ).get("hmac_secret", "")
    from central.config import HMAC_SHARED_SECRET
    if HMAC_SHARED_SECRET and HMAC_SHARED_SECRET != "change-me":
        hmac_secret = HMAC_SHARED_SECRET

    if hmac_secret and hmac_secret != "change-me":
        expected = hmac_mod.new(
            hmac_secret.encode("utf-8"), body, hashlib.sha256
        ).hexdigest()
        if not hmac_mod.compare_digest(hmac_sig, expected):
            log.warning("HMAC verification failed for agent=%s", agent_id)
            return JSONResponse(content={"error": "invalid HMAC signature"}, status_code=401)

    ok = await store.check_and_store_batch(batch_id, agent_id)
    if not ok:
        return JSONResponse(content={"error": "duplicate batch"}, status_code=409)

    queues = request.app.state.queues
    received_at = datetime.now(timezone.utc)
    success_count = 0
    parse_errors = 0

    for log_entry in logs:
        log_type = log_entry.get("log_type", "")
        raw_line = log_entry.get("line", "")

        parser = PARSERS.get(log_type)
        if not parser:
            parse_errors += 1
            continue

        try:
            parsed = parser(raw_line)
        except Exception:
            parse_errors += 1
            log.debug("Parse failed for log_type=%s line=%s", log_type, raw_line[:100])
            continue

        if not parsed:
            parse_errors += 1
            continue

        doc = {
            "verified_agent_id": agent_id,
            "verified_campus": log_entry.get("campus"),
            "log_type": log_type,
            "timestamp": parsed.get("timestamp"),
            "received_at": received_at.isoformat(),
            "batch_id": batch_id,
            "log_data": parsed,
        }

        # DUAL PATH routing
        if log_type == "audit":
            queues.ml_queue.put_nowait(doc)
        else:
            queues.rule_queue.put_nowait(doc)

        success_count += 1

    await store.upsert_agent(agent_id, {
        "last_heartbeat": received_at.isoformat(),
        "status": "online",
        "display_name": payload.get("display_name", agent_id),
        "campus": payload.get("campus"),
        "role": payload.get("role"),
    })

    return JSONResponse(
        content={
            "status": "accepted",
            "batch_id": batch_id,
            "processed": success_count,
            "parse_errors": parse_errors,
        },
        status_code=202,
    )


@router.post("/api/v1/heartbeat")
async def heartbeat(request: Request):
    body = await request.body()
    try:
        payload = json.loads(body)
    except json.JSONDecodeError:
        return JSONResponse(content={"error": "invalid JSON"}, status_code=400)

    agent_id = payload.get("agent_id", request.headers.get("X-Agent-ID", ""))
    if not agent_id:
        return JSONResponse(content={"error": "missing agent_id"}, status_code=400)

    store = request.app.state.store
    now = datetime.now(timezone.utc)

    await store.upsert_agent(agent_id, {
        "last_heartbeat": now.isoformat(),
        "status": "online",
        "log_offsets": payload.get("log_offsets", {}),
        "uptime_seconds": payload.get("uptime_seconds"),
    })

    return {"status": "ok"}