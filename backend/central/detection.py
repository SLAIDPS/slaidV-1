"""
SLAID HIDS — Detection Engine State
Initializes parsers, rule loader, and rule engine.
"""

import logging
from pathlib import Path

from central.parsers.auth_parser import AuthParser
from central.parsers.os_parser import OSParser
from central.parsers.app_parser import AppParser
from central.parsers.database_parser import DatabaseParser
from central.parsers.web_parser import WebParser
from central.workers.rule_loader import RuleLoader
from central.workers.rule_engine import RuleEngine

log = logging.getLogger("slaid.detection")

# Global state
_parsers = {}
_engine = None
_initialized = False


def init_engine():
    global _engine, _parsers, _initialized
    if _initialized:
        return

    rules_dir = Path(__file__).parent / "rules"
    loader = RuleLoader()

    for f in ["auth_rules.yaml", "os_rules.yaml", "app_rules.yaml",
              "database_rules.yaml", "web_rules.yaml"]:
        loader.load_file(str(rules_dir / f))

    _engine = RuleEngine(loader.rules)
    _parsers = {
        "auth": AuthParser(),
        "os": OSParser(),
        "app": AppParser(),
        "database": DatabaseParser(),
        "web": WebParser(),
    }
    _initialized = True
    log.info("Detection engine initialized with %d rules", len(loader.rules))


def process_logs(log_type: str, lines: list, agent_id: str = "unknown") -> list:
    """Parse log lines through the rule engine. Returns list of alert dicts."""
    global _initialized
    if not _initialized:
        init_engine()

    parser = _parsers.get(log_type)
    if not parser:
        return []

    new_alerts = []
    for line in lines:
        event = parser.parse(line)
        if event:
            matched = _engine.evaluate_event(event, agent_id=agent_id)
            new_alerts.extend(matched)
    return new_alerts