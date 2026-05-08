"""SLAID Security — HMAC request verification, nonce tracking, IP validation."""
from __future__ import annotations

import hashlib
import hmac as hmac_mod
import re
import time
from typing import Any

from fastapi import HTTPException, Request, status

from central.config import HMAC_SHARED_SECRET


class RequestVerifier:
    """Verifies incoming agent requests: HMAC signature + timestamp freshness."""

    def __init__(self, secret: str | None = None) -> None:
        self.secret = secret or HMAC_SHARED_SECRET
        self._seen_nonces: dict[str, float] = {}
        self.nonce_max_age = 300
        self.nonce_max_stored = 50000

    async def verify(self, request: Request) -> dict[str, Any]:
        """Verify HMAC on request. Returns parsed payload or raises HTTPException."""
        body = await request.body()

        agent_id = request.headers.get("X-Agent-ID", "")
        timestamp_str = request.headers.get("X-Timestamp", "")
        nonce = request.headers.get("X-Nonce", "")
        signature = request.headers.get("X-Signature", "")

        if not timestamp_str or not nonce or not signature:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Missing HMAC headers (X-Timestamp, X-Nonce, X-Signature)",
            )

        try:
            timestamp = int(timestamp_str)
        except ValueError:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid X-Timestamp header",
            )

        if not self.secret or self.secret == "change-me":
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="HMAC secret not configured on central server",
            )

        if abs(time.time() - timestamp) > self.nonce_max_age:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Request timestamp expired",
            )

        if not self._check_nonce(nonce):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Replay detected: nonce already used",
            )

        message = f"{timestamp}.{nonce}".encode() + body
        expected = hmac_mod.new(
            self.secret.encode(), message, hashlib.sha256
        ).hexdigest()

        if not hmac_mod.compare_digest(expected, signature):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid HMAC signature",
            )

        return {
            "verified_agent_id": agent_id,
            "verified": True,
        }

    def _check_nonce(self, nonce: str) -> bool:
        now = time.time()
        expired = [n for n, t in self._seen_nonces.items() if now - t > self.nonce_max_age]
        for n in expired:
            del self._seen_nonces[n]
        if nonce in self._seen_nonces:
            return False
        self._seen_nonces[nonce] = now
        if len(self._seen_nonces) > self.nonce_max_stored:
            sorted_items = sorted(self._seen_nonces.items(), key=lambda x: x[1])
            for n, _ in sorted_items[: len(self._seen_nonces) - self.nonce_max_stored]:
                del self._seen_nonces[n]
        return True


def validate_ip(ip: str) -> bool:
    """Validate IPv4 address format."""
    pattern = r"^(\d{1,3}\.){3}\d{1,3}$"
    if not re.match(pattern, ip):
        return False
    return all(0 <= int(octet) <= 255 for octet in ip.split("."))


def detect_sql_injection(input_string: str) -> bool:
    """Detect SQL injection patterns. Returns True if injection detected."""
    if not input_string:
        return False
    patterns = [
        r"'\s*OR\s+'?\d+'?\s*=\s*'?\d+",
        r"'\s*OR\s+1\s*=\s*1",
        r"UNION\s+SELECT",
        r";\s*DROP\s+TABLE",
        r";\s*DELETE\s+FROM",
        r"'\s*;\s*--",
        r"EXEC\s*\(",
        r"xp_cmdshell",
    ]
    s = input_string.upper()
    for p in patterns:
        if re.search(p, s):
            return True
    return False


def sanitize_input(input_string: str) -> str:
    """Sanitize user input to prevent XSS."""
    if not input_string:
        return ""
    import html
    return html.escape(str(input_string), quote=True)