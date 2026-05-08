"""SLAID Data Store — InMemory (dev) and MongoDB (production) backends."""
from __future__ import annotations

import asyncio
import logging
from collections import defaultdict
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from typing import Any

from central.auth import hash_password, random_id
from central.config import (
    ALLOW_MEMORY_STORE,
    DEFAULT_ADMIN_EMAIL,
    DEFAULT_ADMIN_PASSWORD,
    DEFAULT_ADMIN_USERNAME,
    DEFAULT_SECURITY_EMAIL,
    DEFAULT_SECURITY_PASSWORD,
    DEFAULT_SECURITY_USERNAME,
    MONGO_DB_NAME,
    MONGO_URI,
    SEEN_BATCH_TTL_SECONDS,
)

log = logging.getLogger("slaid.central.store")


class InMemoryStore:
    """In-memory store for development/testing. Data lost on restart."""

    def __init__(self) -> None:
        self._lock = asyncio.Lock()
        self.logs: list[dict[str, Any]] = []
        self.raw_logs: list[dict[str, Any]] = []
        self.alerts: list[dict[str, Any]] = []
        self.agents: dict[str, dict[str, Any]] = {}
        self.blocked_ips: dict[str, dict[str, Any]] = {}
        self.audit_trail: list[dict[str, Any]] = []
        self.seen_batches: dict[str, datetime] = {}
        self.counters = defaultdict(int)
        self.users: list[dict[str, Any]] = []
        self.commands: list[dict[str, Any]] = []
        self.config: dict[str, Any] = {}
        self.traffic_history: dict[datetime, int] = {}
        self.attack_history: dict[datetime, int] = {}
        self._seed_users()

    async def ensure_indexes(self) -> None: pass

    # --- Batches ---
    async def check_and_store_batch(self, batch_id: str, agent_id: str) -> bool:
        async with self._lock:
            self._expire_seen_batches()
            if batch_id in self.seen_batches:
                return False
            self.seen_batches[batch_id] = datetime.now(UTC)
            return True

    def _expire_seen_batches(self) -> None:
        cutoff = datetime.now(UTC) - timedelta(seconds=SEEN_BATCH_TTL_SECONDS)
        for bid in [b for b, t in self.seen_batches.items() if t < cutoff]:
            del self.seen_batches[bid]

    # --- Logs ---
    async def store_raw_log(self, doc: dict) -> dict:
        async with self._lock:
            item = deepcopy(doc)
            item["raw_log_id"] = item.get("raw_log_id") or random_id("RAW")
            item["_id"] = len(self.raw_logs) + 1
            self.raw_logs.append(item)
            return item

    async def get_raw_log(self, raw_log_id: str) -> dict | None:
        async with self._lock:
            for r in self.raw_logs:
                if r.get("raw_log_id") == raw_log_id:
                    return deepcopy(r)
        return None

    async def store_log(self, doc: dict) -> dict:
        async with self._lock:
            now = datetime.now(UTC).replace(second=0, microsecond=0)
            self.traffic_history[now] = self.traffic_history.get(now, 0) + 1
            if doc.get("detection_result") == "Attack":
                self.attack_history[now] = self.attack_history.get(now, 0) + 1
            item = deepcopy(doc)
            item["_id"] = len(self.logs) + 1
            self.logs.append(item)
            return item

    async def list_logs(self, *, agent_id=None, log_type=None, detection_result=None,
                        severity=None, from_time=None, to_time=None, query=None,
                        limit=100) -> list[dict]:
        async with self._lock:
            rows = list(self.logs)
            if agent_id: rows = [r for r in rows if r.get("verified_agent_id") == agent_id]
            if log_type: rows = [r for r in rows if r.get("log_type") == log_type]
            if detection_result: rows = [r for r in rows if r.get("detection_result") == detection_result]
            if severity: rows = [r for r in rows if r.get("severity") == severity]
            if from_time: rows = [r for r in rows if (r.get("received_at") or datetime.min.replace(tzinfo=UTC)) >= from_time]
            if to_time: rows = [r for r in rows if (r.get("received_at") or datetime.max.replace(tzinfo=UTC)) <= to_time]
            if query:
                q = query.lower()
                rows = [r for r in rows if q in str(r.get("log_data", "")).lower() or q in str(r.get("detection_result", "")).lower()]
            rows.sort(key=lambda r: r.get("received_at", datetime.now(UTC)), reverse=True)
            return deepcopy(rows[:limit])

    # --- Alerts ---
    async def store_alert(self, doc: dict) -> dict:
        async with self._lock:
            self.counters["alert"] += 1
            item = deepcopy(doc)
            item["alert_id"] = f"ALT-{datetime.now(UTC):%Y%m%d}-{self.counters['alert']:05d}"
            self.alerts.append(item)
            return item

    async def list_alerts(self, *, status=None, severity=None, assigned_to=None,
                          agent_id=None, from_time=None, to_time=None, query=None,
                          limit=200) -> list[dict]:
        async with self._lock:
            rows = list(self.alerts)
            if status: rows = [r for r in rows if r.get("status") == status]
            if severity: rows = [r for r in rows if r.get("severity") == severity]
            if assigned_to: rows = [r for r in rows if r.get("assigned_to") == assigned_to]
            if agent_id: rows = [r for r in rows if r.get("agent_id") == agent_id]
            if from_time: rows = [r for r in rows if (r.get("created_at") or datetime.min.replace(tzinfo=UTC)) >= from_time]
            if to_time: rows = [r for r in rows if (r.get("created_at") or datetime.max.replace(tzinfo=UTC)) <= to_time]
            if query:
                q = query.lower()
                rows = [r for r in rows if q in str(r.get("title", "")).lower() or q in str(r.get("description", "")).lower()]
            rows.sort(key=lambda r: (r.get("threat_score", 0), r["created_at"]), reverse=True)
            return deepcopy(rows[:limit])

    async def update_alert(self, alert_id: str, status: str, notes: str | None, actor: str) -> dict | None:
        async with self._lock:
            for a in self.alerts:
                if a["alert_id"] == alert_id:
                    a["status"] = status
                    a["updated_at"] = datetime.now(UTC)
                    a["last_action_by"] = actor
                    if notes: a["notes"] = notes
                    return deepcopy(a)
        return None

    # --- Agents ---
    async def register_agent(self, doc: dict) -> dict:
        async with self._lock:
            agent_id = doc["agent_id"]
            current = deepcopy(self.agents.get(agent_id, {}))
            current.update(deepcopy(doc))
            self.agents[agent_id] = current
            return deepcopy(current)

    async def upsert_agent(self, agent_id: str, doc: dict) -> None:
        async with self._lock:
            current = self.agents.get(agent_id, {})
            merged = deepcopy(current)
            merged.update(deepcopy(doc))
            self.agents[agent_id] = merged

    async def list_agents(self) -> list[dict]:
        async with self._lock:
            return deepcopy(list(self.agents.values()))

    async def get_agent(self, agent_id: str) -> dict | None:
        async with self._lock:
            d = self.agents.get(agent_id)
            return deepcopy(d) if d else None

    # --- Users ---
    async def create_user(self, doc: dict) -> None:
        async with self._lock:
            self.users.append(deepcopy(doc))

    async def list_users(self) -> list[dict]:
        async with self._lock:
            return deepcopy(self.users)

    async def get_user_by_username(self, username: str) -> dict | None:
        async with self._lock:
            for u in self.users:
                if u["username"] == username:
                    return deepcopy(u)
        return None

    async def get_user_by_email(self, email: str) -> dict | None:
        async with self._lock:
            for u in self.users:
                if u.get("email") == email:
                    return deepcopy(u)
        return None

    async def update_user(self, username: str, updates: dict) -> None:
        async with self._lock:
            for u in self.users:
                if u["username"] == username:
                    u.update(deepcopy(updates))
                    return

    async def deactivate_user(self, username: str) -> dict | None:
        async with self._lock:
            for u in self.users:
                if u["username"] == username:
                    u["is_active"] = False
                    u["updated_at"] = datetime.now(UTC)
                    return deepcopy(u)
        return None

    # --- Blocked IPs ---
    async def create_blocked_ip(self, doc: dict) -> dict:
        async with self._lock:
            item = deepcopy(doc)
            item["ip"] = item["ip"].strip()
            self.blocked_ips[item["ip"]] = item
            return deepcopy(item)

    async def remove_blocked_ip(self, ip: str, released_by: str | None = None, reason: str | None = None) -> dict | None:
        async with self._lock:
            entry = self.blocked_ips.get(ip.strip())
            if not entry:
                return None
            entry["status"] = "released"
            entry["released_at"] = datetime.now(UTC)
            entry["released_by"] = released_by
            entry["release_reason"] = reason
            return deepcopy(entry)

    async def list_blocked_ips(self, *, status: str = "active") -> list[dict]:
        async with self._lock:
            rows = [r for r in self.blocked_ips.values() if r.get("status") == status]
            rows.sort(key=lambda r: r.get("blocked_at", datetime.now(UTC)), reverse=True)
            return deepcopy(rows)

    async def get_blocked_ip(self, ip: str) -> dict | None:
        async with self._lock:
            entry = self.blocked_ips.get(ip.strip())
            return deepcopy(entry) if entry else None

    # --- Commands ---
    async def create_command(self, doc: dict) -> None:
        async with self._lock:
            self.commands.append(deepcopy(doc))

    async def list_commands(self, *, agent_id=None, status=None, command_type=None, limit=200) -> list[dict]:
        async with self._lock:
            rows = list(self.commands)
            if agent_id: rows = [r for r in rows if r.get("agent_id") == agent_id]
            if status: rows = [r for r in rows if r.get("status") == status]
            if command_type: rows = [r for r in rows if r.get("command_type") == command_type]
            rows.sort(key=lambda r: r["created_at"], reverse=True)
            return deepcopy(rows[:limit])

    # --- Audit Trail ---
    async def append_audit_event(self, doc: dict) -> None:
        async with self._lock:
            self.audit_trail.append(deepcopy(doc))

    async def list_audit_events(self) -> list[dict]:
        async with self._lock:
            return deepcopy(sorted(self.audit_trail, key=lambda r: r["timestamp"], reverse=True))

    # --- Config ---
    async def get_config(self) -> dict:
        async with self._lock:
            return deepcopy(self.config)

    async def set_config(self, doc: dict) -> None:
        async with self._lock:
            self.config = deepcopy(doc)

    # --- Stats ---
    async def get_stats(self) -> dict:
        async with self._lock:
            total = len(self.logs)
            attacks = sum(1 for r in self.logs if r.get("detection_result") == "Attack")
            suspicious = sum(1 for r in self.logs if r.get("detection_result") == "Suspicious")
            alerts = sum(1 for a in self.alerts if a.get("status") not in {"resolved", "false_positive"})
            blocked = sum(1 for b in self.blocked_ips.values() if b.get("status") == "active")
            cutoff = datetime.now(UTC) - timedelta(minutes=5)
            active = sum(1 for a in self.agents.values()
                        if (a.get("last_heartbeat") or datetime.min.replace(tzinfo=UTC)) >= cutoff
                        and a.get("status") not in {"revoked", "offline"})
            by_type: dict[str, int] = defaultdict(int)
            for r in self.logs:
                by_type[str(r.get("log_type") or "unknown")] += 1
            traffic = self._compute_traffic(15)
            return {
                "total_logs": total, "alerts_count": alerts,
                "attack_count": attacks, "suspicious_count": suspicious,
                "blocked_ips_count": blocked, "active_agents": active,
                "detection_rate": round((attacks + suspicious) / total, 4) if total else 0,
                "logs_by_type": dict(by_type),
                "traffic": traffic,
            }

    async def get_traffic_stats(self, window_minutes: int = 15) -> list[dict]:
        async with self._lock:
            return self._compute_traffic(window_minutes)

    def _compute_traffic(self, window: int) -> list[dict]:
        now = datetime.now(UTC).replace(second=0, microsecond=0)
        cutoff = now - timedelta(minutes=window)
        for k in list(self.traffic_history.keys()):
            if k < cutoff: del self.traffic_history[k]
        for k in list(self.attack_history.keys()):
            if k < cutoff: del self.attack_history[k]
        return [{"time": (cutoff + timedelta(minutes=i)).isoformat(),
                 "total": self.traffic_history.get(cutoff + timedelta(minutes=i), 0),
                 "attacks": self.attack_history.get(cutoff + timedelta(minutes=i), 0)}
                for i in range(window)]

    async def clear_logs(self) -> dict:
        async with self._lock:
            counts = {"logs": len(self.logs), "raw_logs": len(self.raw_logs), "alerts": len(self.alerts)}
            self.logs, self.raw_logs, self.alerts = [], [], []
            return counts

    def _seed_users(self) -> None:
        self.users = [
            {"user_id": random_id("USR"), "username": DEFAULT_ADMIN_USERNAME,
             "password_hash": hash_password(DEFAULT_ADMIN_PASSWORD), "role": "admin",
             "full_name": "SLAID Admin", "email": DEFAULT_ADMIN_EMAIL,
             "is_active": True, "created_at": datetime.now(UTC),
             "updated_at": datetime.now(UTC), "last_login": None},
            {"user_id": random_id("USR"), "username": DEFAULT_SECURITY_USERNAME,
             "password_hash": hash_password(DEFAULT_SECURITY_PASSWORD), "role": "security_user",
             "full_name": "SLAID Security", "email": DEFAULT_SECURITY_EMAIL,
             "is_active": True, "created_at": datetime.now(UTC),
             "updated_at": datetime.now(UTC), "last_login": None},
        ]


class MongoStore:
    """MongoDB store for production."""

    def __init__(self) -> None:
        from motor.motor_asyncio import AsyncIOMotorClient
        self.traffic_history: dict[datetime, int] = {}
        self.attack_history: dict[datetime, int] = {}
        self.client = AsyncIOMotorClient(MONGO_URI)
        self.db = self.client[MONGO_DB_NAME]

    async def ensure_indexes(self) -> None:
        from pymongo import ASCENDING, DESCENDING
        await self.db.logs.create_index([("verified_agent_id", ASCENDING), ("timestamp", DESCENDING)])
        await self.db.logs.create_index([("received_at", DESCENDING)])
        await self.db.logs.create_index([("detection_result", ASCENDING), ("received_at", DESCENDING)])
        await self.db.alerts.create_index([("status", ASCENDING), ("created_at", DESCENDING)])
        await self.db.alerts.create_index([("severity", ASCENDING), ("status", ASCENDING)])
        await self.db.blocked_ips.create_index([("ip", ASCENDING)], unique=True)
        await self.db.seen_batches.create_index("created_at", expireAfterSeconds=SEEN_BATCH_TTL_SECONDS)
        await self.db.seen_batches.create_index("batch_id", unique=True)
        await self.db.users.create_index("username", unique=True)
        await self.db.audit_trail.create_index([("timestamp", DESCENDING)])
        await self._seed_users()

    async def check_and_store_batch(self, batch_id: str, agent_id: str) -> bool:
        existing = await self.db.seen_batches.find_one({"batch_id": batch_id})
        if existing:
            return False
        await self.db.seen_batches.insert_one({"batch_id": batch_id, "agent_id": agent_id, "created_at": datetime.now(UTC)})
        return True

    async def store_raw_log(self, doc: dict) -> dict:
        payload = dict(doc)
        payload["raw_log_id"] = payload.get("raw_log_id") or random_id("RAW")
        await self.db.raw_logs.insert_one(payload)
        return payload

    async def get_raw_log(self, raw_log_id: str) -> dict | None:
        return await self.db.raw_logs.find_one({"raw_log_id": raw_log_id})

    async def store_log(self, doc: dict) -> dict:
        now = datetime.now(UTC).replace(second=0, microsecond=0)
        self.traffic_history[now] = self.traffic_history.get(now, 0) + 1
        if doc.get("detection_result") == "Attack":
            self.attack_history[now] = self.attack_history.get(now, 0) + 1
        result = await self.db.logs.insert_one(doc)
        stored = dict(doc)
        stored["_id"] = result.inserted_id
        return stored

    async def list_logs(self, *, agent_id=None, log_type=None, detection_result=None,
                        severity=None, from_time=None, to_time=None, query=None,
                        limit=100) -> list[dict]:
        mq = {}
        if agent_id: mq["verified_agent_id"] = agent_id
        if log_type: mq["log_type"] = log_type
        if detection_result: mq["detection_result"] = detection_result
        if severity: mq["severity"] = severity
        if from_time or to_time:
            mq["received_at"] = {}
            if from_time: mq["received_at"]["$gte"] = from_time
            if to_time: mq["received_at"]["$lte"] = to_time
        if query:
            mq["$or"] = [{"detection_result": {"$regex": query, "$options": "i"}},
                         {"log_data.raw_message": {"$regex": query, "$options": "i"}}]
        return await self.db.logs.find(mq).sort("received_at", -1).to_list(length=limit)

    async def store_alert(self, doc: dict) -> dict:
        counter = await self.db.counters.find_one_and_update(
            {"_id": "alert"}, {"$inc": {"value": 1}}, upsert=True, return_document=True)
        seq = int((counter or {}).get("value", 1))
        payload = dict(doc)
        payload["alert_id"] = f"ALT-{datetime.now(UTC):%Y%m%d}-{seq:05d}"
        await self.db.alerts.insert_one(payload)
        return payload

    async def list_alerts(self, *, status=None, severity=None, assigned_to=None,
                          agent_id=None, from_time=None, to_time=None, query=None,
                          limit=200) -> list[dict]:
        mq = {}
        if status: mq["status"] = status
        if severity: mq["severity"] = severity
        if assigned_to: mq["assigned_to"] = assigned_to
        if agent_id: mq["agent_id"] = agent_id
        if from_time or to_time:
            mq["created_at"] = {}
            if from_time: mq["created_at"]["$gte"] = from_time
            if to_time: mq["created_at"]["$lte"] = to_time
        if query:
            mq["$or"] = [{"title": {"$regex": query, "$options": "i"}},
                         {"description": {"$regex": query, "$options": "i"}}]
        return await self.db.alerts.find(mq).sort([("threat_score", -1), ("created_at", -1)]).to_list(length=limit)

    async def update_alert(self, alert_id: str, status: str, notes: str | None, actor: str) -> dict | None:
        updates = {"status": status, "updated_at": datetime.now(UTC), "last_action_by": actor}
        if notes: updates["notes"] = notes
        await self.db.alerts.update_one({"alert_id": alert_id}, {"$set": updates})
        return await self.db.alerts.find_one({"alert_id": alert_id})

    async def register_agent(self, doc: dict) -> dict:
        await self.db.agents.update_one({"agent_id": doc["agent_id"]}, {"$set": doc}, upsert=True)
        return await self.db.agents.find_one({"agent_id": doc["agent_id"]})

    async def upsert_agent(self, agent_id: str, doc: dict) -> None:
        await self.db.agents.update_one({"agent_id": agent_id}, {"$set": doc}, upsert=True)

    async def list_agents(self) -> list[dict]:
        return await self.db.agents.find().to_list(length=500)

    async def get_agent(self, agent_id: str) -> dict | None:
        return await self.db.agents.find_one({"agent_id": agent_id})

    async def create_user(self, doc: dict) -> None:
        await self.db.users.insert_one(doc)

    async def list_users(self) -> list[dict]:
        return await self.db.users.find().to_list(length=200)

    async def get_user_by_username(self, username: str) -> dict | None:
        return await self.db.users.find_one({"username": username})

    async def get_user_by_email(self, email: str) -> dict | None:
        return await self.db.users.find_one({"email": email})

    async def update_user(self, username: str, updates: dict) -> None:
        await self.db.users.update_one({"username": username}, {"$set": updates})

    async def deactivate_user(self, username: str) -> dict | None:
        await self.db.users.update_one({"username": username}, {"$set": {"is_active": False, "updated_at": datetime.now(UTC)}})
        return await self.db.users.find_one({"username": username})

    async def create_blocked_ip(self, doc: dict) -> dict:
        await self.db.blocked_ips.update_one({"ip": doc["ip"]}, {"$set": doc}, upsert=True)
        return await self.db.blocked_ips.find_one({"ip": doc["ip"]})

    async def remove_blocked_ip(self, ip: str, released_by: str | None = None, reason: str | None = None) -> dict | None:
        updates = {"status": "released", "released_at": datetime.now(UTC), "released_by": released_by, "release_reason": reason}
        await self.db.blocked_ips.update_one({"ip": ip}, {"$set": updates})
        return await self.db.blocked_ips.find_one({"ip": ip})

    async def list_blocked_ips(self, *, status: str = "active") -> list[dict]:
        return await self.db.blocked_ips.find({"status": status} if status else {}).sort("blocked_at", -1).to_list(length=500)

    async def get_blocked_ip(self, ip: str) -> dict | None:
        return await self.db.blocked_ips.find_one({"ip": ip})

    async def create_command(self, doc: dict) -> None:
        await self.db.commands.insert_one(doc)

    async def list_commands(self, *, agent_id=None, status=None, command_type=None, limit=200) -> list[dict]:
        mq = {}
        if agent_id: mq["agent_id"] = agent_id
        if status: mq["status"] = status
        if command_type: mq["command_type"] = command_type
        return await self.db.commands.find(mq).sort("created_at", -1).to_list(length=limit)

    async def append_audit_event(self, doc: dict) -> None:
        await self.db.audit_trail.insert_one(doc)

    async def list_audit_events(self) -> list[dict]:
        return await self.db.audit_trail.find().sort("timestamp", -1).to_list(length=500)

    async def get_config(self) -> dict:
        return await self.db.config.find_one({"_id": "runtime"}) or {}

    async def set_config(self, doc: dict) -> None:
        await self.db.config.update_one({"_id": "runtime"}, {"$set": {"_id": "runtime", **doc}}, upsert=True)

    async def get_stats(self) -> dict:
        total = await self.db.logs.count_documents({})
        attacks = await self.db.logs.count_documents({"detection_result": "Attack"})
        suspicious = await self.db.logs.count_documents({"detection_result": "Suspicious"})
        alerts = await self.db.alerts.count_documents({"status": {"$nin": ["resolved", "false_positive"]}})
        blocked = await self.db.blocked_ips.count_documents({"status": "active"})
        cutoff = datetime.now(UTC) - timedelta(minutes=5)
        active = await self.db.agents.count_documents({"last_heartbeat": {"$gte": cutoff}, "status": {"$nin": ["revoked", "offline"]}})
        pipeline = [{"$group": {"_id": "$log_type", "count": {"$sum": 1}}}]
        by_type = {r["_id"] or "unknown": r["count"] async for r in self.db.logs.aggregate(pipeline)}
        return {"total_logs": total, "alerts_count": alerts, "attack_count": attacks,
                "suspicious_count": suspicious, "blocked_ips_count": blocked,
                "active_agents": active,
                "detection_rate": round((attacks + suspicious) / total, 4) if total else 0,
                "logs_by_type": by_type, "traffic": []}

    async def get_traffic_stats(self, window_minutes: int = 15) -> list[dict]:
        return []

    async def clear_logs(self) -> dict:
        lc = await self.db.logs.count_documents({})
        rc = await self.db.raw_logs.count_documents({})
        ac = await self.db.alerts.count_documents({})
        await self.db.logs.delete_many({})
        await self.db.raw_logs.delete_many({})
        await self.db.alerts.delete_many({})
        return {"logs": lc, "raw_logs": rc, "alerts": ac}

    async def _seed_users(self) -> None:
        seeds = [
            {"user_id": random_id("USR"), "username": DEFAULT_ADMIN_USERNAME,
             "password_hash": hash_password(DEFAULT_ADMIN_PASSWORD), "role": "admin",
             "full_name": "SLAID Admin", "email": DEFAULT_ADMIN_EMAIL,
             "is_active": True, "created_at": datetime.now(UTC),
             "updated_at": datetime.now(UTC), "last_login": None},
            {"user_id": random_id("USR"), "username": DEFAULT_SECURITY_USERNAME,
             "password_hash": hash_password(DEFAULT_SECURITY_PASSWORD), "role": "security_user",
             "full_name": "SLAID Security", "email": DEFAULT_SECURITY_EMAIL,
             "is_active": True, "created_at": datetime.now(UTC),
             "updated_at": datetime.now(UTC), "last_login": None},
        ]
        for u in seeds:
            await self.db.users.update_one({"username": u["username"]}, {"$setOnInsert": u}, upsert=True)


_MONGO_RETRY = 5

def build_store() -> "InMemoryStore | MongoStore":
    if ALLOW_MEMORY_STORE:
        log.info("Using InMemoryStore (SLAID_ALLOW_MEMORY_STORE=true)")
        return InMemoryStore()
    last_exc = None
    for _ in range(_MONGO_RETRY):
        try:
            import pymongo
            pymongo.MongoClient(MONGO_URI, serverSelectionTimeoutMS=5000).admin.command("ping")
            log.info("Using MongoStore")
            return MongoStore()
        except Exception as e:
            last_exc = e
    if ALLOW_MEMORY_STORE:
        log.warning("MongoDB unavailable, falling back to InMemoryStore")
        return InMemoryStore()
    raise RuntimeError(f"MongoDB unavailable and memory store not enabled: {last_exc}")