"""
Sigma-like rule engine.

Design decision: rather than hard-coding thresholds in Python (as the
signature detectors do for simple cases), higher-level correlation rules
live in YAML so a blue-teamer can add/tune detection logic without
touching code — same philosophy as Sigma. Each rule declares a condition
against a rolling per-IP counter maintained by the engine.

Rule format (rules/*.yaml):
    name: bruteforce_same_ip
    description: >
      More than N failed logins from the same IP within a time window.
    severity: high
    condition:
      metric: failed_logins        # counter name tracked by the engine
      operator: gte
      threshold: 20
      window_seconds: 60
    mitre: bruteforce_login          # signature key to reuse MITRE mapping
"""

from __future__ import annotations

import glob
import logging
import operator as op
from dataclasses import dataclass
from pathlib import Path

import yaml

logger = logging.getLogger("hydratrap.rules")

_OPS = {
    "gte": op.ge,
    "gt": op.gt,
    "lte": op.le,
    "lt": op.lt,
    "eq": op.eq,
}


@dataclass
class Rule:
    name: str
    description: str
    severity: str
    metric: str
    operator: str
    threshold: float
    window_seconds: int
    mitre: str


def load_rules(rules_dir: str = "rules") -> list[Rule]:
    rules: list[Rule] = []
    for path in sorted(glob.glob(str(Path(rules_dir) / "*.yaml"))):
        with open(path, encoding="utf-8") as fh:
            raw = yaml.safe_load(fh)
        cond = raw["condition"]
        rules.append(
            Rule(
                name=raw["name"],
                description=raw.get("description", "").strip(),
                severity=raw.get("severity", "medium"),
                metric=cond["metric"],
                operator=cond["operator"],
                threshold=cond["threshold"],
                window_seconds=cond.get("window_seconds", 60),
                mitre=raw.get("mitre", ""),
            )
        )
    logger.info("Loaded %d rules from %s", len(rules), rules_dir)
    return rules


def evaluate(rules: list[Rule], metrics: dict[str, float]) -> list[Rule]:
    """Return every rule whose condition is satisfied by the given metrics snapshot."""
    triggered = []
    for rule in rules:
        value = metrics.get(rule.metric)
        if value is None:
            continue
        comparator = _OPS[rule.operator]
        if comparator(value, rule.threshold):
            triggered.append(rule)
    return triggered
