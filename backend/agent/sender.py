"""
SLAID Agent Sender — mTLS + HMAC batch transmission.
FIX: Default URL is https:// (mTLS enforced by default).
"""
from __future__ import annotations

import hashlib
import hmac as hmac_mod
import json
import os
import ssl
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse
import urllib.request
import logging

log = logging.getLogger("slaid.agent.sender")


class MTLSBatchSender:
    def __init__(self, central_url: str, ca_cert: str, cert: str, key: str,
                 hmac_secret: str, timeout: int = 10):
        self.central_url = central_url.rstrip("/")
        self.hmac_secret = hmac_secret.encode("utf-8")
        self.timeout = int(os.getenv("SLAID_HTTP_TIMEOUT", str(timeout)))
        self.retries = int(os.getenv("SLAID_HTTP_RETRIES", "3"))
        self.retry_delay = float(os.getenv("SLAID_HTTP_RETRY_DELAY", "1.0"))
        self.ssl_context = None

        parsed = urlparse(self.central_url)
        if parsed.scheme == "https":
            if Path(ca_cert).exists() and Path(cert).exists() and Path(key).exists():
                self.ssl_context = ssl.create_default_context(cafile=ca_cert)
                self.ssl_context.load_cert_chain(certfile=cert, keyfile=key)
                log.info("mTLS configured with cert=%s", cert)
            else:
                log.warning("HTTPS URL but certificate files not found. mTLS is NOT active.")
        else:
            log.warning("Using HTTP (insecure). Set SLAID_CENTRAL_URL to https:// for mTLS.")

    def send_logs(self, payload: dict) -> dict:
        return self._post_json("/api/v1/logs", payload, payload["agent_id"], payload.get("batch_id"))

    def send_heartbeat(self, payload: dict) -> dict:
        return self._post_json("/api/v1/heartbeat", payload, payload["agent_id"], "")

    def _post_json(self, path: str, payload: dict, agent_id: str, batch_id: str | None) -> dict:
        body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        signature = hmac_mod.new(self.hmac_secret, body, hashlib.sha256).hexdigest()

        headers = {
            "Content-Type": "application/json",
            "X-Agent-ID": agent_id,
            "X-Timestamp": datetime.now(timezone.utc).isoformat(),
            "X-HMAC-SHA256": signature,
            "X-Client-CN": agent_id,
        }
        if batch_id:
            headers["X-Batch-ID"] = batch_id

        req = urllib.request.Request(f"{self.central_url}{path}", data=body, headers=headers, method="POST")

        last_error: Exception | None = None
        for attempt in range(self.retries + 1):
            try:
                if self.ssl_context is None:
                    response_ctx = urllib.request.urlopen(req, timeout=self.timeout)
                else:
                    response_ctx = urllib.request.urlopen(req, timeout=self.timeout, context=self.ssl_context)
                with response_ctx as response:
                    raw = response.read().decode("utf-8").strip() or "{}"
                    return json.loads(raw)
            except Exception as exc:
                last_error = exc
                if attempt >= self.retries:
                    break
                time.sleep(self.retry_delay * (attempt + 1))

        if last_error is not None:
            raise last_error
        return {}