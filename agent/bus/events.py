"""
events.py — Pydantic v2 typed event models for CryptoVeil's pub/sub bus.

All inter-module communication flows exclusively through these models.
Topic naming convention:  <layer>.<category>.<subcategory>

  sensor.*          — raw OS / browser telemetry
  engine.*          — analysis results produced by reasoning engines
  forensics.*       — audit trail checkpoints
  browser.*         — data received from the Chrome extension
"""
from __future__ import annotations

import os
import socket
import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field


# ---------------------------------------------------------------------------
# Default Device Resolution
# ---------------------------------------------------------------------------

def _resolve_default_device_id() -> str:
    env_id = os.environ.get("CRYPTOVEIL_DEVICE_ID")
    if env_id:
        return env_id
    try:
        return f"DEV-{socket.gethostname()}"
    except Exception:
        return "DEV-LOCAL-01"


# ---------------------------------------------------------------------------
# Severity
# ---------------------------------------------------------------------------

class EventSeverity(str, Enum):
    INFO     = "info"
    LOW      = "low"
    MEDIUM   = "medium"
    HIGH     = "high"
    CRITICAL = "critical"


# ---------------------------------------------------------------------------
# Base
# ---------------------------------------------------------------------------

class BaseEvent(BaseModel):
    event_id:          str            = Field(default_factory=lambda: str(uuid.uuid4()))
    device_id:         str            = Field(default_factory=_resolve_default_device_id)
    timestamp:         float          = Field(
        default_factory=lambda: datetime.now(timezone.utc).timestamp()
    )
    timezone_name:     str            = "UTC"
    severity:          EventSeverity  = EventSeverity.INFO
    source:            str            = "unknown"
    topic:             str            = "event.base"
    detection_reason:  Optional[str]  = None
    finding_limits:    Optional[str]  = None
    evidence:          dict[str, Any] = Field(default_factory=dict)
    is_simulated:      bool           = False
    mitre_id:          Optional[str]  = None
    mitre_name:        Optional[str]  = None
    binding_id:        Optional[str]  = None
    principal_id:      Optional[str]  = None
    audit_seq:         Optional[int]  = None

    model_config = {"frozen": False}

    def _default_finding_limits(self, raw: dict[str, Any]) -> str:
        """Documents the analytical boundaries and false-positive limits of each signal."""
        topic = self.topic or ""
        if topic == "sensor.filesystem.entropy":
            return (
                "Heuristic signal, not proof of compromise: elevated Shannon entropy and rapid writes "
                "also occur legitimately in compression, installer unpacking, or encrypted backup jobs."
            )
        if topic == "engine.network.c2":
            return (
                "Timing metadata heuristic only (no deep packet inspection): periodic intervals also occur "
                "in SaaS sync agents, telemetry heartbeats, and WebSocket keepalives."
            )
        if topic == "engine.network.dga":
            return (
                "Hostname lexical heuristic via best-effort reverse DNS: random-looking labels also appear "
                "in CDN edge hostnames, cloud load balancers, and ephemeral service endpoints."
            )
        if topic in ("sensor.clipboard.swap", "sensor.clipboard.changed"):
            return (
                "SHA-256 transition timing heuristic (raw clipboard text is never stored): rapid updates "
                "can also originate from password managers, text expanders, or developer utilities."
            )
        if topic in ("engine.mitre.alert", "engine.antiforensic.detected"):
            return (
                "User-mode process polling rule match (no kernel driver visibility): administrative automation "
                "and legitimate IT tooling can match ATT&CK-mapped command-line patterns."
            )
        if topic.startswith("browser."):
            return (
                "Client-side DOM & URL heuristic indicator: relies on hostname characteristics and extension visibility; "
                "warrants review alongside endpoint context rather than proving compromise alone."
            )
        return "Telemetry observation recorded for trace correlation and integrity verification."

    def to_normalized_dict(self) -> dict[str, Any]:
        """
        Produces a normalized representation conforming to CryptoVeil's
        unified event structure, preserving reasons and analytical limits.
        """
        raw = self.model_dump(mode="json")
        # Compute intuitive detection reason if not explicitly provided
        reason = self.detection_reason
        if not reason:
            if hasattr(self, "description") and getattr(self, "description"):
                reason = str(getattr(self, "description"))
            elif hasattr(self, "status") and getattr(self, "status"):
                reason = str(getattr(self, "status"))
            elif hasattr(self, "matched_pattern"):
                reason = f"Pattern matched: {getattr(self, 'matched_pattern')}"
            elif hasattr(self, "event_kind"):
                reason = f"Browser {getattr(self, 'event_kind')} telemetry"
            elif self.topic == "engine.network.c2":
                reason = f"C2 beaconing indicator to {raw.get('remote_addr')}:{raw.get('remote_port')} (CoV={raw.get('coefficient_of_variation')})"
            elif self.topic == "engine.network.dga":
                reason = f"DGA hostname indicator on {raw.get('hostname')} (entropy={raw.get('entropy_score')})"
            elif self.topic == "sensor.filesystem.entropy":
                reason = (
                    f"Filesystem entropy activity (H={raw.get('entropy')} bits/byte)"
                    if not raw.get("burst_triggered")
                    else f"High-entropy write-burst indicator (H={raw.get('entropy')} bits/byte, burst={raw.get('burst_count')})"
                )
            else:
                reason = f"Event recorded on topic {self.topic}"

        limits = self.finding_limits or self._default_finding_limits(raw)

        # Non-sensitive metadata dictionary
        excluded = {
            "event_id", "device_id", "timestamp", "timezone_name",
            "severity", "source", "topic", "detection_reason", "finding_limits",
            "evidence", "is_simulated", "mitre_id", "mitre_name"
        }
        metadata = {k: v for k, v in raw.items() if k not in excluded}
        
        # Merge explicitly attached evidence with relevant metadata indicators
        collected_evidence = dict(self.evidence)
        for key in ("content_hash", "file_path", "entropy", "remote_addr", "remote_port", "hostname", "pid", "exe"):
            if key in raw and key not in collected_evidence:
                collected_evidence[key] = raw[key]

        return {
            **raw,  # preserve original raw fields for backwards-compatibility
            "event_id": self.event_id,
            "device_id": self.device_id,
            "timestamp": self.timestamp,
            "timezone_name": self.timezone_name,
            "source": self.source,
            "event_type": self.topic,
            "severity": self.severity.value if isinstance(self.severity, EventSeverity) else str(self.severity),
            "detection_reason": reason,
            "finding_limits": limits,
            "evidence": collected_evidence,
            "is_simulated": self.is_simulated,
            "mitre_id": self.mitre_id or getattr(self, "mitre_id", None),
            "mitre_name": self.mitre_name or getattr(self, "mitre_name", None),
            "metadata": metadata,
        }


# ---------------------------------------------------------------------------
# Sensor events
# ---------------------------------------------------------------------------

class ClipboardChangedEvent(BaseEvent):
    topic:          str = "sensor.clipboard.changed"
    source:         str = "clipboard_watcher"
    content_hash:   str
    content_length: int
    was_swapped:    bool          = False
    previous_hash:  Optional[str] = None
    delta_ms:       Optional[float] = None
    status:         str           = "Clipboard Change"


class ClipboardSwapEvent(BaseEvent):
    topic:         str = "sensor.clipboard.swap"
    source:        str = "clipboard_watcher"
    severity:      EventSeverity = EventSeverity.HIGH
    expected_hash: str
    observed_hash: str
    delta_ms:      Optional[float] = None
    status:        str = "Clipboard Hijack Suspected"


class FileEntropyEvent(BaseEvent):
    topic:             str = "sensor.filesystem.entropy"
    source:            str = "entropy_watcher"
    file_path:         str
    entropy:           float
    event_kind:        str   # modified | created | moved
    burst_count:       int   = 0
    burst_triggered:   bool  = False
    detection_title:   str   = "Filesystem Entropy Telemetry"
    modification_rate: Optional[float] = None


class ProcessSpawnedEvent(BaseEvent):
    topic:       str = "sensor.process.spawned"
    source:      str = "process_watcher"
    pid:         int
    name:        str
    exe:         str
    cmdline:     str
    ppid:        int
    parent_name: str
    parent_exe:  str
    username:    str
    create_time: float


class ProcessTerminatedEvent(BaseEvent):
    topic:       str = "sensor.process.terminated"
    source:      str = "process_watcher"
    pid:         int
    name:        str
    exe:         Optional[str] = None
    parent_name: Optional[str] = None
    returncode:  Optional[int] = None


class NetworkConnectionEvent(BaseEvent):
    topic:        str = "sensor.network.connection"
    source:       str = "network_engine"
    pid:          int
    process_name: str
    local_addr:   str
    local_port:   int
    remote_addr:  str
    remote_port:  int
    status:       str


# ---------------------------------------------------------------------------
# Engine events
# ---------------------------------------------------------------------------

class MitreAlertEvent(BaseEvent):
    topic:        str          = "engine.mitre.alert"
    source:       str          = "mitre_engine"
    severity:     EventSeverity = EventSeverity.HIGH
    mitre_id:     str
    mitre_name:   str
    description:  str
    pid:          int
    process_name: str
    parent_name:  str
    cmdline:      str
    rule_id:      str


class C2BeaconEvent(BaseEvent):
    topic:                    str          = "engine.network.c2"
    source:                   str          = "network_engine"
    severity:                 EventSeverity = EventSeverity.CRITICAL
    pid:                      int
    process_name:             str
    remote_addr:              str
    remote_port:              int
    beacon_count:             int
    avg_interval_seconds:     float
    coefficient_of_variation: float


class DgaDetectedEvent(BaseEvent):
    topic:        str          = "engine.network.dga"
    source:       str          = "network_engine"
    severity:     EventSeverity = EventSeverity.HIGH
    hostname:     str
    entropy_score: float
    vowel_ratio:  float
    digit_ratio:  float
    label_length: int
    pid:          Optional[int] = None
    process_name: Optional[str] = None


class AntiForensicEvent(BaseEvent):
    topic:           str          = "engine.antiforensic.detected"
    source:          str          = "process_watcher"
    severity:        EventSeverity = EventSeverity.CRITICAL
    pid:             int
    process_name:    str
    cmdline:         str
    matched_pattern: str


# ---------------------------------------------------------------------------
# Browser events
# ---------------------------------------------------------------------------

class BrowserTelemetryEvent(BaseEvent):
    topic:        str = "browser.telemetry"
    source:       str = "extension"
    event_kind:   str   # site_warning | shadow_ai | obfuscation | interstitial
    hostname:     Optional[str] = None
    trust_score:  Optional[int] = None
    user_email:   Optional[str] = None
    browser_name: Optional[str] = None
    client_id:    Optional[str] = None
    account_id:   Optional[str] = None
    detection_reason: Optional[str] = None
    detail:       dict[str, Any] = Field(default_factory=dict)


# ---------------------------------------------------------------------------
# Forensics events
# ---------------------------------------------------------------------------

class AuditCheckpointEvent(BaseEvent):
    topic:            str          = "forensics.checkpoint"
    source:           str          = "audit_logger"
    severity:         EventSeverity = EventSeverity.INFO
    checkpoint_seq:   int
    events_included:  int
    merkle_root:      str
    signature:        str
    public_key:       str


# ---------------------------------------------------------------------------
# Registry  (used for WebSocket deserialisation)
# ---------------------------------------------------------------------------

EVENT_REGISTRY: dict[str, type[BaseEvent]] = {
    "sensor.clipboard.changed":      ClipboardChangedEvent,
    "sensor.clipboard.swap":         ClipboardSwapEvent,
    "sensor.filesystem.entropy":     FileEntropyEvent,
    "sensor.process.spawned":        ProcessSpawnedEvent,
    "sensor.process.terminated":     ProcessTerminatedEvent,
    "sensor.network.connection":     NetworkConnectionEvent,
    "engine.mitre.alert":            MitreAlertEvent,
    "engine.network.c2":             C2BeaconEvent,
    "engine.network.dga":            DgaDetectedEvent,
    "engine.antiforensic.detected":  AntiForensicEvent,
    "browser.telemetry":             BrowserTelemetryEvent,
    "forensics.checkpoint":          AuditCheckpointEvent,
}
