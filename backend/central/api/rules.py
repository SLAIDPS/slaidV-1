"""Read-only detection rules API (YAML is the source of truth on the central server)."""
from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException

from central.middleware.rbac import get_current_user
from central.workers.rule_loader import RuleLoader

router = APIRouter(prefix="/api/v1/rules", tags=["rules"])

_RULE_FILES = (
    "auth_rules.yaml",
    "web_rules.yaml",
    "app_rules.yaml",
    "database_rules.yaml",
    "os_rules.yaml",
)


def _load_all_rules() -> list:
    loader = RuleLoader()
    rules_dir = Path(__file__).resolve().parent.parent / "rules"
    for name in _RULE_FILES:
        p = rules_dir / name
        if p.exists():
            loader.load_file(str(p))
    return loader.rules


def _serialize(rule) -> dict:
    now = datetime.now(UTC).isoformat()
    return {
        "id": rule.id,
        "name": rule.name,
        "description": getattr(rule, "description", "") or rule.name,
        "category": rule.log_type or "general",
        "severity": rule.severity,
        "enabled": True,
        "condition": rule.pattern or str(rule.condition or ""),
        "created_at": now,
        "updated_at": now,
        "rule_type": rule.type,
        "tags": list(rule.tags or []),
    }


@router.get("")
async def list_rules(_user=Depends(get_current_user)):
    return [_serialize(r) for r in _load_all_rules()]


@router.get("/{rule_id}")
async def get_rule(rule_id: str, _user=Depends(get_current_user)):
    for r in _load_all_rules():
        if r.id == rule_id:
            return _serialize(r)
    raise HTTPException(status_code=404, detail="Rule not found")


@router.post("")
async def create_rule(_user=Depends(get_current_user)):
    raise HTTPException(
        status_code=501,
        detail="Rule changes are applied by editing YAML under central/rules/ and restarting or redeploying central.",
    )


@router.put("/{rule_id}")
async def update_rule(rule_id: str, _user=Depends(get_current_user)):
    raise HTTPException(status_code=501, detail="YAML-backed rules cannot be updated via API.")


@router.patch("/{rule_id}/toggle")
async def toggle_rule(rule_id: str, _user=Depends(get_current_user)):
    raise HTTPException(status_code=501, detail="YAML-backed rules cannot be toggled via API.")


@router.delete("/{rule_id}")
async def delete_rule(rule_id: str, _user=Depends(get_current_user)):
    raise HTTPException(status_code=501, detail="YAML-backed rules cannot be deleted via API.")
