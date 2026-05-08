"""
SLAID Action Executor — Runs on monitored hosts as a systemd service.
Listens on localhost:9001 ONLY. Executes only pre-approved command templates.

FIXES vs original:
1. Nonce expiry (300s) and periodic cleanup
2. No default HMAC secret — must be set via env var
3. Parameter validation against shell injection
"""
from __future__ import annotations

import hashlib
import hmac as hmac_mod
import json
import os
import re
import shlex
import subprocess
import time
from pathlib import Path
from typing import Any

from flask import Flask, jsonify, request
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger("slaid.executor")

app = Flask(__name__)

APPROVED_PATH = Path(__file__).with_name("approved_commands.json")
NONCE_PATH = Path(os.getenv("SLAID_NONCE_PATH", "/var/lib/slaid-executor/nonces.json"))
HMAC_SECRET = os.getenv("SLAID_EXECUTOR_HMAC_SECRET", "")
NONCE_MAX_AGE = int(os.getenv("SLAID_NONCE_MAX_AGE", "300"))
NONCE_MAX_STORED = int(os.getenv("SLAID_NONCE_MAX_STORED", "10000"))
EXECUTOR_SAFE_MODE = os.getenv("SLAID_EXECUTOR_SAFE_MODE", "true").lower() == "true"

_SHELL_DANGEROUS_RE = re.compile(r'[;|&`$(){}[\]<>\\!]')
_IP_RE = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")

if not HMAC_SECRET:
    log.error("SLAID_EXECUTOR_HMAC_SECRET is not set. Executor will REJECT all commands.")
if EXECUTOR_SAFE_MODE:
    log.info("Executor started in SAFE MODE")
else:
    log.warning("Executor started in ACTIVE MODE")


def load_approved() -> dict:
    if not APPROVED_PATH.exists():
        log.error("approved_commands.json not found at %s", APPROVED_PATH)
        return {}
    return json.loads(APPROVED_PATH.read_text(encoding="utf-8"))


def load_nonces() -> dict:
    if not NONCE_PATH.exists():
        return {}
    try:
        return json.loads(NONCE_PATH.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return {}


def save_nonces(nonces: dict) -> None:
    NONCE_PATH.parent.mkdir(parents=True, exist_ok=True)
    NONCE_PATH.write_text(json.dumps(nonces), encoding="utf-8")


def prune_nonces(nonces: dict) -> dict:
    now = time.time()
    cutoff = now - NONCE_MAX_AGE
    expired = [n for n, ts in nonces.items() if ts < cutoff]
    for n in expired:
        del nonces[n]
    if len(nonces) > NONCE_MAX_STORED:
        sorted_nonces = sorted(nonces.items(), key=lambda x: x[1])
        for nonce, _ in sorted_nonces[: len(nonces) - NONCE_MAX_STORED]:
            del nonces[nonce]
    return nonces


def verify_signature(body: bytes, signature: str) -> bool:
    if not HMAC_SECRET:
        return False
    expected = hmac_mod.new(HMAC_SECRET.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return hmac_mod.compare_digest(expected, signature)


def validate_params(command_type: str, params: dict[str, Any]) -> str | None:
    if not params:
        return None
    if command_type in ("block_ip", "unblock_ip"):
        ip = params.get("ip", "")
        if not ip:
            return "Missing parameter: ip"
        if not _IP_RE.match(ip):
            return f"Invalid IP address: {ip}"
    if command_type == "kill_process":
        pid = params.get("pid", "")
        if not pid:
            return "Missing parameter: pid"
        try:
            int(pid)
        except ValueError:
            return f"Invalid PID: {pid}"
    for key, value in params.items():
        if isinstance(value, str) and _SHELL_DANGEROUS_RE.search(value):
            return f"Potentially dangerous value in parameter '{key}'"
    return None


@app.post("/execute")
def execute():
    if not HMAC_SECRET:
        return jsonify({"error": "HMAC secret not configured"}), 500

    body = request.get_data()
    signature = request.headers.get("X-Signature", "")
    if not verify_signature(body, signature):
        log.warning("Invalid signature received from %s", request.remote_addr)
        return jsonify({"error": "invalid signature"}), 401

    payload = request.get_json(force=True)
    if not payload:
        return jsonify({"error": "invalid JSON body"}), 400

    nonces = load_nonces()
    nonce = payload.get("nonce")
    if not nonce:
        return jsonify({"error": "missing nonce"}), 400
    if nonce in nonces:
        log.warning("Replayed nonce: %s", nonce)
        return jsonify({"error": "replayed nonce"}), 409

    nonce_timestamp = payload.get("timestamp", 0)
    if nonce_timestamp and abs(time.time() - nonce_timestamp) > NONCE_MAX_AGE:
        return jsonify({"error": "nonce expired"}), 408

    approved = load_approved()
    command_type = payload.get("command_type")
    template = approved.get(command_type)
    if not template:
        log.warning("Unknown command type: %s", command_type)
        return jsonify({"error": "command not approved"}), 403

    params = payload.get("params") or {}
    validation_error = validate_params(command_type, params)
    if validation_error:
        return jsonify({"error": validation_error}), 400

    try:
        command = template.format(**params)
    except KeyError as exc:
        return jsonify({"error": f"missing parameter {exc.args[0]}"}), 400

    try:
        shlex.split(command)
    except ValueError:
        return jsonify({"error": "invalid command format"}), 400

    nonces[nonce] = int(time.time())
    nonces = prune_nonces(nonces)
    save_nonces(nonces)

    if EXECUTOR_SAFE_MODE:
        log.info("SAFE_MODE: command validated but suppressed: %s", command)
        return jsonify({"status": "accepted", "mode": "safe", "command": command})

    log.info("EXECUTING: %s", command)
    result = subprocess.run(shlex.split(command), capture_output=True, text=True, check=False, timeout=30)
    log.info("RESULT: code=%d", result.returncode)

    if result.returncode != 0:
        log.warning("Command failed: %s — stderr: %s", command, result.stderr[:500])

    return jsonify({
        "status": "executed" if result.returncode == 0 else "failed",
        "command": command,
        "returncode": result.returncode,
        "stdout": result.stdout[:2000],
        "stderr": result.stderr[:2000],
    })


@app.get("/health")
def health():
    return jsonify({"status": "ok", "safe_mode": EXECUTOR_SAFE_MODE, "hmac_configured": bool(HMAC_SECRET)})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=9001)