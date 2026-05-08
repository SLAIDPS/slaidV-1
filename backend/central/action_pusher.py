"""SLAID Action Pusher — Pushes signed commands to agent-side executors."""
from __future__ import annotations
import hashlib
import hmac as hmac_mod
import json
import logging
import os
import time
import urllib.request
from typing import Any

log = logging.getLogger("slaid.central.action_pusher")

EXECUTOR_HMAC_SECRET = os.getenv("SLAID_EXECUTOR_HMAC_SECRET", "")


class ActionPusher:
    """Push HMAC-signed commands to agent executors on localhost:9001."""

    def push(self, executor_url: str, command_type: str, params: dict[str, Any]) -> dict:
        nonce = f"{time.time()}-{os.urandom(8).hex()}"
        payload = {
            "command_type": command_type,
            "params": params,
            "nonce": nonce,
            "timestamp": time.time(),
        }

        body = json.dumps(payload, sort_keys=True).encode("utf-8")
        if EXECUTOR_HMAC_SECRET:
            signature = hmac_mod.new(
                EXECUTOR_HMAC_SECRET.encode("utf-8"), body, hashlib.sha256
            ).hexdigest()
        else:
            log.warning("No EXECUTOR_HMAC_SECRET set — command will be rejected")
            signature = ""

        headers = {
            "Content-Type": "application/json",
            "X-Signature": signature,
        }

        req = urllib.request.Request(
            executor_url + "/execute", data=body, headers=headers, method="POST"
        )

        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except Exception as e:
            log.error("Failed to push command to %s: %s", executor_url, e)
            return {"status": "failed", "error": str(e)}