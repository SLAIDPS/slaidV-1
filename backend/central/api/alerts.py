"""Alerts query endpoint — returns alerts in both paginated (Next.js dashboard)
and plain-array (Vite dashboards) formats.

Dashboard field mapping:
  Backend field        ->  Dashboard field
  alert_id             ->  id
  created_at           ->  timestamp
  agent_id             ->  source_agent
  detection_result     ->  event_type
  (not stored)         ->  rule_ids = []
  (not stored)         ->  ml_anomaly_score = null
  (not stored)         ->  raw_event = {}

When 'page' query param is provided, returns paginated envelope:
  { data: [...], total: N, page: N, limit: N, total_pages: N }

Otherwise returns plain array for backward compatibility.
"""
from __future__ import annotations

import math
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, Query, Request

from central.middleware.rbac import require_permission


router = APIRouter(prefix="/api/v1", tags=["alerts"])


def _transform_alert(alert: dict[str, Any]) -> dict[str, Any]:
    """Transform backend alert to dashboard-expected shape.
    Keeps original fields too so Vite dashboards still work.
    """
    created_at = alert.get("created_at")
    if isinstance(created_at, datetime):
        created_at = created_at.isoformat()

    updated_at = alert.get("updated_at")
    if isinstance(updated_at, datetime):
        updated_at = updated_at.isoformat()

    return {
        # Dashboard fields (Next.js)
        "id": alert.get("alert_id", ""),
        "timestamp": created_at or "",
        "source_agent": alert.get("agent_id", "unknown"),
        "event_type": alert.get("detection_result", alert.get("title", "")),
        "rule_ids": [],
        "ml_anomaly_score": None,
        "raw_event": {},
        # Original backend fields (kept for Vite dashboards)
        "alert_id": alert.get("alert_id"),
        "agent_id": alert.get("agent_id"),
        "campus": alert.get("campus"),
        "severity": alert.get("severity", "low"),
        "threat_score": alert.get("threat_score", 0),
        "detection_result": alert.get("detection_result"),
        "title": alert.get("title"),
        "description": alert.get("description", ""),
        "status": alert.get("status", "new"),
        "assigned_to": alert.get("assigned_to"),
        "recommended_action": alert.get("recommended_action"),
        "ai_summary": alert.get("ai_summary"),
        "created_at": created_at,
        "updated_at": updated_at,
    }


@router.get("/alerts")
async def list_alerts(
    request: Request,
    status: str | None = None,
    severity: str | None = None,
    assigned_to: str | None = None,
    agent_id: str | None = None,
    source_agent: str | None = None,
    from_time: datetime | None = None,
    to_time: datetime | None = None,
    q: str | None = None,
    search: str | None = None,
    page: int = Query(1, ge=1),
    limit: int = Query(25, ge=1, le=200),
    _user=Depends(require_permission("A1")),
):
    store = request.app.state.store

    # Map dashboard search param to backend query param
    query = q or search
    # Map dashboard source_agent filter to backend agent_id
    effective_agent = agent_id or source_agent

    if page > 0:
        # Paginated mode — Next.js dashboard sends page=1&limit=25
        all_alerts = await store.list_alerts(
            status=status,
            severity=severity,
            assigned_to=assigned_to,
            agent_id=effective_agent,
            from_time=from_time,
            to_time=to_time,
            query=query,
            limit=10000,
        )
        total = len(all_alerts)
        total_pages = max(1, math.ceil(total / limit))
        start = (page - 1) * limit
        page_alerts = all_alerts[start : start + limit]

        return {
            "data": [_transform_alert(a) for a in page_alerts],
            "total": total,
            "page": page,
            "limit": limit,
            "total_pages": total_pages,
        }

    # Plain array mode — backward compatible for Vite dashboards
    alerts = await store.list_alerts(
        status=status,
        severity=severity,
        assigned_to=assigned_to,
        agent_id=effective_agent,
        from_time=from_time,
        to_time=to_time,
        query=query,
        limit=limit,
    )
    return [_transform_alert(a) for a in alerts]