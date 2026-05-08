"""
SLAID HIDS — Rule Loader
Loads detection rules from YAML files and provides the Rule dataclass.
"""

import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import yaml

log = logging.getLogger("slaid.rule_loader")


@dataclass
class Rule:
    """A single detection rule."""
    id: str = ""
    name: str = ""
    log_type: str = ""             # auth | os | app | database | web | (empty = all)
    type: str = "signature"        # signature | threshold | correlation
    severity: str = "medium"       # low | medium | high | critical
    pattern: str = ""              # regex for signature type
    condition: dict = field(default_factory=dict)  # for threshold/correlation
    tags: list = field(default_factory=list)


class RuleLoader:
    """Loads Rule objects from YAML rule files."""

    def __init__(self):
        self.rules: list[Rule] = []

    def load_file(self, filepath: str) -> list[Rule]:
        """Load rules from a single YAML file. Returns list of Rule objects."""
        path = Path(filepath)
        if not path.exists():
            log.warning("Rule file not found: %s", filepath)
            return []

        with open(path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)

        if not data:
            return []

        loaded = []
        rules_data = data.get("rules", data) if isinstance(data, dict) else data

        for item in rules_data:
            if not isinstance(item, dict):
                continue
            rule = Rule(
                id=item.get("id", ""),
                name=item.get("name", ""),
                log_type=item.get("log_type", ""),
                type=item.get("type", "signature"),
                severity=item.get("severity", "medium"),
                pattern=item.get("pattern", ""),
                condition=item.get("condition", {}),
                tags=item.get("tags", []),
            )
            if rule.id:
                loaded.append(rule)
                self.rules.append(rule)

        log.info("Loaded %d rules from %s", len(loaded), path.name)
        return loaded

    def load_directory(self, dirpath: str) -> int:
        """Load all .yaml/.yml files from a directory. Returns total count."""
        d = Path(dirpath)
        total = 0
        for f in sorted(d.glob("*.yaml")):
            total += len(self.load_file(str(f)))
        for f in sorted(d.glob("*.yml")):
            total += len(self.load_file(str(f)))
        log.info("Total rules loaded: %d", len(self.rules))
        return total