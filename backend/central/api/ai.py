"""AI assistant endpoint."""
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
