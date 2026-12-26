"""
mitre_engine.py — MITRE ATT&CK rule DSL evaluator + live process graph.

Subscribes to sensor.process.spawned events, evaluates every spawn against
the rule set loaded from process_rules.json (editable without code changes,
per README), and publishes MitreAlertEvent for any match.

Also maintains an in-memory process ancestry graph (nodes + edges) for the
dashboard's live graph panel and the GET /api/process/graph endpoint.
"""
from __future__ import annotations

import json
import logging
import re
from pathlib import Path
from typing import Any

from ..bus.event_bus import EventBroker
from ..bus.events import (
    EventSeverity,
    MitreAlertEvent,
    ProcessSpawnedEvent,
    ProcessTerminatedEvent,
)
from .rule_manager import RuleManager

log = logging.getLogger("cryptoveil.engines.mitre")

SEVERITY_MAP = {
    "critical": EventSeverity.CRITICAL,
    "high": EventSeverity.HIGH,
    "medium": EventSeverity.MEDIUM,
    "low": EventSeverity.LOW,
}


class MitreEngine:
    def __init__(self, broker: EventBroker, rules_path: str | Path, rule_manager: Optional[RuleManager] = None) -> None:
        self._broker = broker
        self._rules_path = Path(rules_path)
        self._rule_manager = rule_manager
        self._rules: list[dict[str, Any]] = []
        self._graph_nodes: dict[int, dict] = {}
        self._graph_edges: list[dict] = []
        self.reload_rules()

    def reload_rules(self) -> None:
        if self._rule_manager:
            self._rules = self._rule_manager.list_rules()
            log.info("MitreEngine synced %d rules from RuleManager", len(self._rules))
            return
        if self._rules_path.exists():
            with open(self._rules_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            self._rules = data.get("rules", [])
            log.info("MitreEngine loaded %d rules from %s", len(self._rules), self._rules_path)

    def attach(self) -> None:
        self._broker.subscribe("sensor.process.spawned", self._on_spawn)
        self._broker.subscribe("sensor.process.terminated", self._on_terminate)

    async def _on_spawn(self, event: ProcessSpawnedEvent) -> None:
        self._graph_nodes[event.pid] = {
            "pid": event.pid,
            "ppid": event.ppid,
            "name": event.name,
            "exe": event.exe,
            "parent_name": event.parent_name,
            "parent_exe": event.parent_exe,
            "cmdline": event.cmdline,
            "username": event.username,
            "create_time": event.create_time,
            "flagged": False,
            "rule_id": None,
            "mitre_id": None,
            "mitre_name": None,
            "description": None,
            "evidence_id": event.event_id,
        }
        if event.ppid:
            self._graph_edges.append({"from": event.ppid, "to": event.pid})

        # Match against active rules
        matched_rule = None
        if self._rule_manager:
            matched_rule = self._rule_manager.evaluate_process(
                event.name, event.parent_name, event.exe, event.cmdline
            )
        else:
            for rule in self._rules:
                if self._matches(rule.get("conditions", {}), event):
                    matched_rule = rule
                    break

        if matched_rule:
            alert_event = MitreAlertEvent(
                severity=SEVERITY_MAP.get(matched_rule.get("severity", "high"), EventSeverity.HIGH),
                mitre_id=matched_rule.get("mitre_id", "T1059.001"),
                mitre_name=matched_rule.get("mitre_name") or matched_rule.get("name", "Process Rule"),
                description=matched_rule.get("description", "Suspicious process spawn pattern"),
                pid=event.pid,
                process_name=event.name,
                parent_name=event.parent_name,
                cmdline=event.cmdline,
                rule_id=matched_rule["id"],
            )
            self._graph_nodes[event.pid]["flagged"] = True
            self._graph_nodes[event.pid]["rule_id"] = matched_rule["id"]
            self._graph_nodes[event.pid]["mitre_id"] = matched_rule.get("mitre_id")
            self._graph_nodes[event.pid]["mitre_name"] = matched_rule.get("mitre_name")
            self._graph_nodes[event.pid]["description"] = matched_rule.get("description")
            self._graph_nodes[event.pid]["evidence_id"] = alert_event.event_id
            await self._broker.publish(alert_event)
            log.warning("MITRE match %s (%s) pid=%s", matched_rule["id"], matched_rule.get("mitre_id"), event.pid)

    async def _on_terminate(self, event: ProcessTerminatedEvent) -> None:
        self._graph_nodes.pop(event.pid, None)
        self._graph_edges = [
            e for e in self._graph_edges if e["from"] != event.pid and e["to"] != event.pid
        ]

    @staticmethod
    def _matches(conditions: dict[str, Any], event: ProcessSpawnedEvent) -> bool:
        name = event.name.lower()
        parent = event.parent_name.lower()
        exe_path = event.exe.lower()
        cmdline = event.cmdline

        if "process_name_in" in conditions:
            allowed = {v.lower() for v in conditions["process_name_in"]}
            if name not in allowed:
                return False

        if "parent_name_in" in conditions:
            allowed = {v.lower() for v in conditions["parent_name_in"]}
            if parent not in allowed:
                return False

        if "parent_name_not_in" in conditions:
            excluded = {v.lower() for v in conditions["parent_name_not_in"]}
            if parent in excluded:
                return False

        if "exe_path_not_contains" in conditions:
            # Masquerading rule: the exe path must NOT contain any of the
            # expected system directories for this to be a match.
            expected_substrings = conditions["exe_path_not_contains"]
            if any(sub.lower() in exe_path for sub in expected_substrings):
                return False

        if "cmdline_regex" in conditions:
            if not re.search(conditions["cmdline_regex"], cmdline, re.IGNORECASE):
                return False

        return True

    def graph(self) -> dict:
        return {"nodes": list(self._graph_nodes.values()), "edges": self._graph_edges}
