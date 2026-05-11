"""
SLAID HIDS — Rule Engine v2
Evaluates LogEvents against YAML-loaded rules (signature, threshold, correlation).
Includes backward-compat evaluate() method for runtime.py.
"""

from __future__ import annotations

import re
import logging
from collections import defaultdict, deque
from datetime import datetime, timedelta
from typing import Any, Callable, Optional

from central.parsers.base_parser import LogEvent

log = logging.getLogger("slaid.rule_engine")


class RuleEngine:
    """Evaluates parsed log events against a set of rules and fires alerts."""

    def __init__(self, rules: list = None, on_alert: Callable | None = None, stats: dict = None):
        self.rules: list = rules or []
        self.on_alert: Callable | None = on_alert
        self.stats: dict[str, Any] = dict(stats) if stats else {}

        # Threshold tracking: group_key -> deque of timestamps
        self._threshold_windows: dict[str, deque] = defaultdict(deque)

        # Correlation tracking: correlation_key -> set of matched rule_ids
        self._correlation_state: dict[str, set] = defaultdict(set)

        # Pre-compile all signature patterns for speed
        self._compiled = {}
        for rule in self.rules:
            if rule.type == "signature" and rule.pattern:
                try:
                    self._compiled[rule.id] = re.compile(rule.pattern, re.IGNORECASE)
                except re.error:
                    log.warning("Bad regex in rule %s: %s", rule.id, rule.pattern)

    # ────────────────────────────────────────────────
    #  Main entry point (new API)
    # ────────────────────────────────────────────────

    def evaluate_event(self, event: LogEvent, agent_id: str = "unknown") -> list[dict]:
        """Evaluate a single LogEvent against all matching rules. Returns list of alert dicts."""
        alerts = []

        for rule in self.rules:
            if rule.log_type and rule.log_type != event.log_type:
                continue

            if rule.type == "signature":
                alert = self._check_signature(rule, event, agent_id)
            elif rule.type == "threshold":
                alert = self._check_threshold(rule, event, agent_id)
            elif rule.type == "correlation":
                alert = self._check_correlation(rule, event, agent_id)
            else:
                continue

            if alert:
                alerts.append(alert)
                if self.on_alert:
                    self.on_alert(alert)

        return alerts

    # ────────────────────────────────────────────────
    #  Signature matching (regex against event fields)
    # ────────────────────────────────────────────────

    def _check_signature(self, rule, event: LogEvent, agent_id: str) -> Optional[dict]:
        compiled = self._compiled.get(rule.id)
        if not compiled:
            return None

        searchable = " ".join(filter(None, [
            event.raw_log,
            event.description,
            str(event.extra) if event.extra else "",
        ]))

        if compiled.search(searchable):
            return self._build_alert(rule, event, agent_id)
        return None

    # ────────────────────────────────────────────────
    #  Threshold matching (count over time window)
    # ────────────────────────────────────────────────

    def _check_threshold(self, rule, event: LogEvent, agent_id: str) -> Optional[dict]:
        compiled = self._compiled.get(rule.id)
        if not compiled:
            return None

        searchable = " ".join(filter(None, [
            event.raw_log,
            event.description,
            str(event.extra) if event.extra else "",
        ]))

        if not compiled.search(searchable):
            return None

        condition = rule.condition or {}
        count_threshold = int(condition.get("count", 5))
        timeframe = int(condition.get("timeframe", 60))

        group_key = f"{rule.id}:{event.source_ip}:{agent_id}"
        window = self._threshold_windows[group_key]

        now = datetime.now()
        cutoff = now - timedelta(seconds=timeframe)
        while window and window[0] < cutoff:
            window.popleft()

        window.append(now)
        current_count = len(window)

        if current_count >= count_threshold:
            return self._build_alert(rule, event, agent_id, extra_info={
                "count": current_count,
                "timeframe": timeframe,
            })
        return None

    # ────────────────────────────────────────────────
    #  Correlation matching (sequence of events)
    # ────────────────────────────────────────────────

    def _check_correlation(self, rule, event: LogEvent, agent_id: str) -> Optional[dict]:
        condition = rule.condition or {}
        sequence = condition.get("sequence", [])
        timeframe = condition.get("timeframe", 300)

        if not sequence:
            return None

        current_step = None
        for i, step_pattern in enumerate(sequence):
            try:
                pat = re.compile(step_pattern, re.IGNORECASE)
                searchable = " ".join(filter(None, [
                    event.raw_log,
                    event.description,
                    str(event.extra) if event.extra else "",
                ]))
                if pat.search(searchable):
                    current_step = i
                    break
            except re.error:
                continue

        if current_step is None:
            return None

        corr_key = f"{rule.id}:{event.source_ip}:{agent_id}"
        matched_steps = self._correlation_state[corr_key]
        matched_steps.add(current_step)

        if len(self._correlation_state) > 1000:
            self._correlation_state.clear()

        required_steps = set(range(len(sequence)))
        if required_steps.issubset(matched_steps):
            matched_steps.clear()
            return self._build_alert(rule, event, agent_id, extra_info={
                "correlation": "all_sequence_matched",
            })
        return None

    # ────────────────────────────────────────────────
    #  Alert builder
    # ────────────────────────────────────────────────

    def _build_alert(self, rule, event: LogEvent, agent_id: str, extra_info: dict | None = None) -> dict:
        desc = getattr(rule, "description", None) or event.description
        alert = {
            "rule_id": rule.id,
            "rule_name": rule.name,
            "log_type": rule.log_type,
            "severity": rule.severity,
            "source_ip": event.source_ip,
            "agent_id": agent_id,
            "timestamp": event.timestamp or datetime.now().isoformat(),
            "tags": rule.tags or [],
            "description": desc,
            "raw_log": event.raw_log,
            "event_type": event.event_type,
            "suggested_action": getattr(rule, "suggested_action", "") or None,
        }
        if extra_info:
            alert["extra_info"] = extra_info
        return alert

    # ────────────────────────────────────────────────
    #  Backward compatibility for runtime.py
    # ────────────────────────────────────────────────

    def evaluate(self, event_dict: dict) -> dict:
        """Backward-compat wrapper for runtime rule_worker (expects dict input/output)."""
        matches = []
        log_type = event_dict.get("log_type") or event_dict.get("log_data", {}).get("log_type", "")
        raw_message = event_dict.get("raw_message") or event_dict.get("log_data", {}).get("raw_message", "")
        source_ip = event_dict.get("ip") or event_dict.get("source_ip", "")
        agent_id = event_dict.get("verified_agent_id", "unknown")

        event = LogEvent(
            timestamp=event_dict.get("timestamp", ""),
            source_ip=source_ip,
            event_type=event_dict.get("event_type", ""),
            description=raw_message[:200],
            raw_log=raw_message,
            log_type=log_type,
            extra=event_dict.get("log_data", {}),
        )

        alerts = self.evaluate_event(event, agent_id=agent_id)

        if alerts:
            matches = [
                {
                    "rule_id": a.get("rule_id", ""),
                    "rule_name": a.get("rule_name", ""),
                    "severity": a.get("severity", "medium"),
                    "confidence": 0.8,
                    "description": a.get("description", ""),
                    "timestamp": a.get("timestamp"),
                    "source": "rule_engine",
                    "suggested_action": a.get("suggested_action"),
                }
                for a in alerts
            ]
        else:
            matches = [{"rule_id": "benign_event", "rule_name": "benign_event",
                        "severity": "low", "confidence": 0.0,
                        "description": "No detection rule matched.",
                        "timestamp": event_dict.get("timestamp"),
                        "source": "rule_engine"}]

        threat_score = 0.7 if any(m["severity"] in ("high", "critical") for m in matches) else 0.1
        threat_label = "Attack" if threat_score > 0.5 else "Normal"

        return {
            "rule_matches": matches,
            "threat_score": threat_score,
            "threat_label": threat_label,
        }

    # ────────────────────────────────────────────────
    #  Utility
    # ────────────────────────────────────────────────

    def clear_thresholds(self):
        """Reset all threshold windows (useful between test batches)."""
        self._threshold_windows.clear()
        self._correlation_state.clear()