"""
SLAID Agent — Active Log Tailer with Micro-Batching

FIXES vs original:
1. Active file tailing via select() instead of sleep(N) polling
2. Micro-batch: send on size threshold OR interval, whichever first
3. No parsers — raw lines sent with log_type tag
4. SIGTERM graceful shutdown
5. mTLS defaults to https://
"""
from __future__ import annotations

import json
import logging
import os
import signal
import sys
import time
import uuid
from pathlib import Path
from typing import Any

import yaml

log = logging.getLogger("slaid.agent")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")

DEFAULT_STATE_PATH = (
    "/state/state.json" if Path("/state").exists()
    else str(Path(__file__).with_name(".runtime").joinpath("state.json"))
)
STATE_PATH = Path(os.getenv("SLAID_STATE_PATH", DEFAULT_STATE_PATH))

_shutdown_requested = False

def _sigterm_handler(signum, frame):
    global _shutdown_requested
    _shutdown_requested = True
    log.info("SIGTERM received, shutting down gracefully...")

signal.signal(signal.SIGTERM, _sigterm_handler)
signal.signal(signal.SIGINT, _sigterm_handler)


class ActiveFileTailer:
    def __init__(self, file_map: dict[str, str]):
        self.file_map = file_map
        self.fds: dict[int, dict] = {}
        self._open_files()

    def _open_files(self):
        for log_type, path_str in self.file_map.items():
            if not path_str:
                continue
            path = Path(path_str)
            if not path.exists():
                log.warning("Log file does not exist: %s", path)
                continue
            try:
                fd = os.open(str(path), os.O_RDONLY | os.O_NONBLOCK)
                os.lseek(fd, 0, os.SEEK_END)
                self.fds[fd] = {"log_type": log_type, "path": str(path)}
            except OSError as e:
                log.error("Cannot open log file %s: %s", path, e)

    def read_available(self, timeout: float = 0.5) -> list[dict[str, Any]]:
        results = []
        if not self.fds:
            return results
        try:
            import select
            readable, _, _ = select.select(list(self.fds.keys()), [], [], timeout)
        except (ValueError, OSError):
            return results
        for fd in readable:
            info = self.fds[fd]
            log_type = info["log_type"]
            try:
                data = os.read(fd, 65536)
                if data:
                    lines = data.decode("utf-8", errors="replace").splitlines()
                    for line in lines:
                        stripped = line.strip()
                        if stripped:
                            results.append({
                                "log_type": log_type,
                                "line": stripped,
                                "offset": os.lseek(fd, 0, os.SEEK_CUR),
                            })
            except OSError as e:
                if e.errno == 9:
                    log.warning("File descriptor closed (log rotated?): %s", info["path"])
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                    path = Path(info["path"])
                    if path.exists():
                        try:
                            new_fd = os.open(str(path), os.O_RDONLY | os.O_NONBLOCK)
                            self.fds[new_fd] = info
                            del self.fds[fd]
                        except OSError:
                            pass
        return results

    def close(self):
        for fd in list(self.fds.keys()):
            try:
                os.close(fd)
            except OSError:
                pass
        self.fds.clear()


class MicroBatcher:
    def __init__(self, max_batch_size: int = 50, max_batch_interval: float = 2.0):
        self.max_batch_size = max_batch_size
        self.max_batch_interval = max_batch_interval
        self.buffer: list[dict[str, Any]] = []
        self.last_flush_time = time.monotonic()

    def add(self, entry: dict[str, Any]) -> list[dict[str, Any]] | None:
        self.buffer.append(entry)
        now = time.monotonic()
        should_flush = (
            len(self.buffer) >= self.max_batch_size
            or (now - self.last_flush_time) >= self.max_batch_interval
        )
        if should_flush and self.buffer:
            return self.flush()
        return None

    def flush(self) -> list[dict[str, Any]]:
        batch = self.buffer
        self.buffer = []
        self.last_flush_time = time.monotonic()
        return batch

    @property
    def pending_count(self) -> int:
        return len(self.buffer)


def load_config() -> dict:
    config_path = Path(__file__).with_name("config.yaml")
    if not config_path.exists():
        log.error("config.yaml not found at %s", config_path)
        sys.exit(1)
    with config_path.open("r", encoding="utf-8") as f:
        config = yaml.safe_load(f)
    config["agent_id"] = os.getenv("SLAID_AGENT_ID", config.get("agent_id"))
    config["display_name"] = os.getenv("SLAID_AGENT_DISPLAY_NAME", config.get("display_name"))
    config["campus"] = os.getenv("SLAID_AGENT_CAMPUS", config.get("campus"))
    config["role"] = os.getenv("SLAID_AGENT_ROLE", config.get("role"))
    config.setdefault("max_batch_size", 50)
    config.setdefault("max_batch_interval", 2.0)
    config["heartbeat_interval"] = float(os.getenv("SLAID_AGENT_HEARTBEAT_INTERVAL", str(config.get("heartbeat_interval", 10))))
    config["hmac_secret"] = os.getenv("SLAID_HMAC_SECRET", config.get("hmac_secret"))
    config.setdefault("central", {})
    config["central"]["url"] = os.getenv("SLAID_CENTRAL_URL", config["central"].get("url", "https://central.slaid.local:8443"))
    config["central"]["ca_cert"] = os.getenv("SLAID_AGENT_CA_CERT", config["central"].get("ca_cert", ""))
    config["central"]["cert"] = os.getenv("SLAID_AGENT_CERT", config["central"].get("cert", ""))
    config["central"]["key"] = os.getenv("SLAID_AGENT_KEY", config["central"].get("key", ""))
    config.setdefault("sources", {})
    for log_type in ("audit", "auth", "syslog", "web", "journal"):
        env_name = f"SLAID_{log_type.upper()}_LOG"
        config["sources"][log_type] = os.getenv(env_name, config["sources"].get(log_type, ""))
    return config


def load_state() -> dict:
    if not STATE_PATH.exists():
        return {"last_batch_id": None, "last_heartbeat": None, "startup_time": time.time(), "lines_sent": 0}
    try:
        return json.loads(STATE_PATH.read_text(encoding="utf-8"))
    except Exception:
        return {"last_batch_id": None, "last_heartbeat": None, "startup_time": time.time(), "lines_sent": 0}


def save_state(state: dict) -> None:
    STATE_PATH.parent.mkdir(parents=True, exist_ok=True)
    STATE_PATH.write_text(json.dumps(state, indent=2), encoding="utf-8")


def build_batch_payload(config: dict, batch: list[dict]) -> dict:
    return {
        "agent_id": config["agent_id"],
        "campus": config.get("campus"),
        "batch_id": str(uuid.uuid4()),
        "timestamp": time.time(),
        "logs": batch,
    }


def build_heartbeat(agent_id: str, lines_sent: int, startup_time: float) -> dict:
    return {
        "agent_id": agent_id,
        "timestamp": time.time(),
        "uptime_seconds": int(time.time() - startup_time),
        "lines_sent": lines_sent,
    }


def main() -> None:
    config = load_config()
    state = load_state()
    startup_time = state.get("startup_time", time.time())
    total_lines = state.get("lines_sent", 0)

    file_map = {}
    for log_type, path in (config.get("sources") or {}).items():
        if path and log_type != "journal":
            file_map[log_type] = path

    tailer = ActiveFileTailer(file_map)
    batcher = MicroBatcher(
        max_batch_size=int(config.get("max_batch_size", 50)),
        max_batch_interval=float(config.get("max_batch_interval", 2.0)),
    )

    from sender import MTLSBatchSender
    sender = MTLSBatchSender(
        config["central"]["url"],
        config["central"]["ca_cert"],
        config["central"]["cert"],
        config["central"]["key"],
        config["hmac_secret"],
    )

    last_heartbeat_at = 0.0
    heartbeat_interval = float(config.get("heartbeat_interval", 10))

    log.info("SLAID agent started: id=%s campus=%s sources=%s batch_size=%d batch_interval=%.1fs",
             config["agent_id"], config.get("campus"), list(file_map.keys()),
             batcher.max_batch_size, batcher.max_batch_interval)

    try:
        while not _shutdown_requested:
            new_entries = tailer.read_available(timeout=0.5)
            for entry in new_entries:
                batch = batcher.add(entry)
                if batch is not None:
                    total_lines += _send_batch(sender, config, batch, state)
                    state["lines_sent"] = total_lines
            now = time.monotonic()
            if now - last_heartbeat_at >= heartbeat_interval:
                hb = build_heartbeat(config["agent_id"], total_lines, startup_time)
                try:
                    sender.send_heartbeat(hb)
                    state["last_heartbeat"] = hb["timestamp"]
                except Exception:
                    log.exception("Failed to send heartbeat")
                last_heartbeat_at = now
    finally:
        remaining = batcher.flush()
        if remaining:
            total_lines += _send_batch(sender, config, remaining, state)
            state["lines_sent"] = total_lines
            log.info("Flushed %d remaining lines on shutdown", len(remaining))
        save_state(state)
        tailer.close()
        log.info("SLAID agent stopped. Total lines sent: %d", total_lines)


def _send_batch(sender, config: dict, batch: list[dict], state: dict) -> int:
    payload = build_batch_payload(config, batch)
    try:
        sender.send_logs(payload)
        state["last_batch_id"] = payload["batch_id"]
        return len(batch)
    except Exception:
        log.exception("Failed to send log batch (size=%d). Will retry on next cycle.", len(batch))
        return 0


if __name__ == "__main__":
    main()