"""
correlation_engine.py — Cross-Boundary Event Correlation & Incident Management.

Brings together browser activity, endpoint telemetry, behavioral anomalies,
and incident response workflows into unified, verifiable incident timelines.
"""
from __future__ import annotations

import json
import logging
import time
import uuid
from collections import deque
from pathlib import Path
from typing import Any, Optional

from ..bus.event_bus import EventBroker
from ..bus.events import BaseEvent

log = logging.getLogger("cryptoveil.correlation")


class CorrelationEngine:
    """
    Correlates disparate browser, endpoint, network, and forensic events
    across a temporal window and manages incident lifecycles with an audit trail.
    """

    def __init__(self, broker: EventBroker, data_dir: Path, max_buffer_size: int = 500) -> None:
        self.broker = broker
        self.data_dir = data_dir
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.incidents_file = self.data_dir / "incidents.json"
        self.audit_trail_file = self.data_dir / "incident_audit.jsonl"

        self._event_buffer: deque[dict[str, Any]] = deque(maxlen=max_buffer_size)
        self._incidents: dict[str, dict[str, Any]] = {}
        self._load_incidents()

    def _load_incidents(self) -> None:
        if self.incidents_file.exists():
            try:
                data = json.loads(self.incidents_file.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    self._incidents = data
            except Exception as e:
                log.warning("Could not read incidents.json: %s", e)
                self._incidents = {}

    def _save_incidents(self) -> None:
        try:
            self.incidents_file.write_text(json.dumps(self._incidents, indent=2), encoding="utf-8")
        except Exception as e:
            log.warning("Could not persist incidents.json: %s", e)

    def attach(self) -> None:
        """Subscribes to all events on the broker."""
        self.broker.subscribe("*", self.process_event)

    async def process_event(self, event: BaseEvent) -> None:
        """Processes incoming events and evaluates correlation patterns."""
        norm = event.to_normalized_dict() if hasattr(event, "to_normalized_dict") else event.model_dump()
        self._event_buffer.append(norm)

        # Trigger correlation analysis strictly on real anomaly/burst events (never benign info saves)
        topic = norm.get("event_type") or norm.get("topic") or ""
        sev = (norm.get("severity") or "info").lower()
        is_real_burst = topic == "sensor.filesystem.entropy" and bool(norm.get("burst_triggered"))

        if sev in ("high", "critical") or is_real_burst or topic in (
            "engine.mitre.alert",
            "engine.network.c2",
            "engine.antiforensic.detected",
            "sensor.clipboard.swap",
        ):
            self._evaluate_correlations(norm)

    def _evaluate_correlations(self, trigger_event: dict[str, Any]) -> None:
        """
        Evaluates cross-boundary patterns connecting browser and endpoint events.
        Requires matching device_id, valid chronological order, true burst_triggered
        for ransomware burst correlations, and explicitly labels temporal proximity.
        """
        trigger_time = float(trigger_event.get("timestamp") or time.time())
        trigger_topic = trigger_event.get("event_type") or trigger_event.get("topic") or ""
        device_id = str(trigger_event.get("device_id") or "")
        trigger_binding = str(trigger_event.get("binding_id") or "")

        correlated_events = []
        has_suspicious_browser = False
        has_mitre_or_suspicious_exec = False
        has_true_file_burst = False
        has_anti_forensic = False

        for ev in reversed(self._event_buffer):
            if str(ev.get("device_id") or "") != device_id:
                continue
            ev_time = float(ev.get("timestamp") or 0)
            if ev_time > trigger_time or (trigger_time - ev_time) > 900:
                break

            ev_topic = ev.get("event_type") or ev.get("topic") or ""
            ev_sev = (ev.get("severity") or "info").lower()

            if ev_topic.startswith("browser."):
                # Only count suspicious browser telemetry (not ordinary site visits) and respect binding isolation
                if ev_sev in ("medium", "high", "critical") or ev.get("event_kind") in ("site_warning", "shadow_ai_network", "shadow_ai_iframe"):
                    if not trigger_binding or str(ev.get("binding_id") or "") == trigger_binding:
                        has_suspicious_browser = True
                        correlated_events.append(ev)
            elif ev_topic == "engine.mitre.alert":
                has_mitre_or_suspicious_exec = True
                correlated_events.append(ev)
            elif ev_topic == "sensor.filesystem.entropy" and bool(ev.get("burst_triggered")):
                has_true_file_burst = True
                correlated_events.append(ev)
            elif ev_topic == "engine.antiforensic.detected":
                has_anti_forensic = True
                correlated_events.append(ev)
            elif ev.get("event_id") == trigger_event.get("event_id"):
                correlated_events.append(ev)

        if has_suspicious_browser and (has_mitre_or_suspicious_exec or has_true_file_burst):
            title = "Temporal Correlation: Suspicious Browser Event & Endpoint Alert"
            existing = any(
                inc.get("title") == title and (trigger_time - float(inc.get("created_at") or 0)) < 300
                for inc in self._incidents.values()
            )
            if not existing:
                contrib_ids = [e.get("event_id") for e in reversed(correlated_events) if e.get("event_id")]
                self.create_incident(
                    title=title,
                    device_id=device_id,
                    severity="high" if not has_true_file_burst else "critical",
                    classification="suspicious_indicator",
                    summary=(
                        "Temporal proximity observed on this device within 15 minutes between suspicious "
                        "browser activity and a corroborated endpoint alert/burst. Does not assert causation without process lineage proof."
                    ),
                    trigger_event_id=trigger_event.get("event_id"),
                    correlated_events=list(reversed(correlated_events)),
                    detection_reason=trigger_event.get("detection_reason", "Cross-boundary temporal indicator"),
                    mitre_id=trigger_event.get("mitre_id"),
                    contributing_event_ids=contrib_ids,
                )

        elif has_anti_forensic and (has_true_file_burst or "c2" in trigger_topic):
            title = "Correlated Anti-Forensics & High-Risk Endpoint Activity"
            existing = any(
                inc.get("title") == title and (trigger_time - float(inc.get("created_at") or 0)) < 300
                for inc in self._incidents.values()
            )
            if not existing:
                contrib_ids = [e.get("event_id") for e in reversed(correlated_events) if e.get("event_id")]
                self.create_incident(
                    title=title,
                    device_id=device_id,
                    severity="critical",
                    classification="confirmed_incident" if has_true_file_burst else "suspicious_indicator",
                    summary=(
                        "Anti-forensic command indicator observed alongside a real high-entropy burst or C2 indicator on this device."
                    ),
                    trigger_event_id=trigger_event.get("event_id"),
                    correlated_events=list(reversed(correlated_events)),
                    detection_reason="Anti-forensic indicator paired with true high-entropy burst or C2 beacon.",
                    mitre_id=trigger_event.get("mitre_id"),
                    contributing_event_ids=contrib_ids,
                )

    def create_incident(
        self,
        title: str,
        device_id: str,
        severity: str = "high",
        classification: str = "suspicious_indicator",
        summary: str = "",
        trigger_event_id: Optional[str] = None,
        correlated_events: Optional[list[dict[str, Any]]] = None,
        detection_reason: str = "",
        creator: str = "CorrelationEngine",
        mitre_id: Optional[str] = None,
        contributing_event_ids: Optional[list[str]] = None,
    ) -> dict[str, Any]:
        """Creates a structured incident record with chronological timeline."""
        now = time.time()
        incident_id = f"INC-{int(now)}-{uuid.uuid4().hex[:6].upper()}"

        record = {
            "incident_id": incident_id,
            "title": title,
            "device_id": device_id,
            "severity": severity,
            "status": "New",  # "New" | "Investigating" | "Resolved" | "False Positive"
            "classification": classification,
            "summary": summary,
            "trigger_event_id": trigger_event_id,
            "contributing_event_ids": contributing_event_ids or [],
            "mitre_id": mitre_id,
            "detection_reason": detection_reason,
            "assigned_to": "Unassigned",
            "created_at": now,
            "updated_at": now,
            "timeline": correlated_events or [],
            "notes": [],
            "response_actions": [],
            "audit_history": [
                {
                    "timestamp": now,
                    "user": creator,
                    "action": "INCIDENT_CREATED",
                    "details": f"Incident created with {len(correlated_events or [])} correlated events.",
                }
            ],
        }

        self._incidents[incident_id] = record
        self._save_incidents()
        self._log_audit(creator, "INCIDENT_CREATED", incident_id, title)
        log.info("Created Correlated Incident: %s — %s (%s)", incident_id, title, severity)
        return record

    def update_incident(
        self,
        incident_id: str,
        status: Optional[str] = None,
        assigned_to: Optional[str] = None,
        note_text: Optional[str] = None,
        response_action: Optional[dict[str, Any]] = None,
        user: str = "Security Analyst",
    ) -> Optional[dict[str, Any]]:
        """Updates incident status, assignment, notes, or response actions with audit logging."""
        if incident_id not in self._incidents:
            return None

        inc = self._incidents[incident_id]
        now = time.time()
        audit_entries = []

        if status and status in ("New", "Open", "Investigating", "Resolved", "False Positive"):
            old_status = inc.get("status")
            if old_status != status:
                inc["status"] = status
                audit_entries.append(f"Status changed from {old_status} to {status}")

        if assigned_to is not None:
            old_assigned = inc.get("assigned_to")
            if old_assigned != assigned_to:
                inc["assigned_to"] = assigned_to
                audit_entries.append(f"Assignment changed from {old_assigned} to {assigned_to}")

        if note_text:
            note_entry = {
                "timestamp": now,
                "author": user,
                "text": note_text.strip(),
            }
            inc["notes"].append(note_entry)
            audit_entries.append("Added analyst investigation note")

        if response_action:
            action_entry = {
                "timestamp": now,
                "author": user,
                **response_action,
            }
            inc["response_actions"].append(action_entry)
            audit_entries.append(f"Performed response action: {response_action.get('action', 'action')}")

        if audit_entries:
            inc["updated_at"] = now
            for entry in audit_entries:
                inc["audit_history"].append({
                    "timestamp": now,
                    "user": user,
                    "action": "INCIDENT_UPDATED",
                    "details": entry,
                })
                self._log_audit(user, "INCIDENT_UPDATED", incident_id, entry)

        self._save_incidents()
        return inc

    def get_incidents(
        self,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        device_id: Optional[str] = None,
    ) -> list[dict[str, Any]]:
        """Returns filtered list of incidents sorted with newest first."""
        result = list(self._incidents.values())
        if status and status != "all":
            result = [i for i in result if i.get("status", "").lower() == status.lower()]
        if severity and severity != "all":
            result = [i for i in result if i.get("severity", "").lower() == severity.lower()]
        if device_id and device_id != "all":
            result = [i for i in result if i.get("device_id") == device_id]
        return sorted(result, key=lambda x: x.get("created_at", 0), reverse=True)

    def get_incident(self, incident_id: str) -> Optional[dict[str, Any]]:
        return self._incidents.get(incident_id)

    def _log_audit(self, user: str, action: str, target: str, details: str) -> None:
        """Appends to the persistent audit log trail."""
        record = {
            "timestamp": time.time(),
            "user": user,
            "action": action,
            "target": target,
            "details": details,
        }
        try:
            with open(self.audit_trail_file, "a", encoding="utf-8") as f:
                f.write(json.dumps(record) + "\n")
        except Exception as e:
            log.warning("Could not write to audit trail: %s", e)

