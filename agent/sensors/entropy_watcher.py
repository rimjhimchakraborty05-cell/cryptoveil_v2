"""
entropy_watcher.py — Filesystem burst-entropy sensor (ransomware indicator).

Uses watchdog's OS-native filesystem push events (no polling) to observe file
creation/modification/moves inside one or more watched directories. Each
touched file's Shannon entropy is sampled; a sustained burst of high-entropy
writes in a short time window is the classic signature of ransomware
encrypting a directory tree in bulk.

Watchdog callbacks run on an OS thread, not the asyncio event loop, so all
publishing goes through EventBroker.publish_threadsafe().
"""
from __future__ import annotations

import logging
import math
import os
import time
from collections import deque
from typing import Deque

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from ..bus.event_bus import EventBroker
from ..bus.events import EventSeverity, FileEntropyEvent

log = logging.getLogger("cryptoveil.sensors.entropy")

ENTROPY_THRESHOLD = 7.2       # bits/byte — near-random data (encrypted/compressed)
SAMPLE_BYTES = 65536          # read at most this many bytes per file
BURST_WINDOW_SECONDS = 20.0   # sliding window for burst detection
BURST_COUNT_THRESHOLD = 8     # high-entropy writes within window → burst


def shannon_entropy(data: bytes) -> float:
    """Shannon entropy in bits/byte of a byte string. 0.0 for empty input."""
    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    n = len(data)
    entropy = 0.0
    for count in freq:
        if count:
            p = count / n
            entropy -= p * math.log2(p)
    return entropy


class _Handler(FileSystemEventHandler):
    def __init__(self, watcher: "EntropyWatcher") -> None:
        self._watcher = watcher

    def on_created(self, event):
        if not event.is_directory:
            self._watcher.handle(event.src_path, "created")

    def on_modified(self, event):
        if not event.is_directory:
            self._watcher.handle(event.src_path, "modified")

    def on_moved(self, event):
        if not event.is_directory:
            self._watcher.handle(event.dest_path, "moved")


class EntropyWatcher:
    """Watches directories for ransomware-style high-entropy write bursts."""

    def __init__(
        self,
        broker: EventBroker,
        watch_paths: list[str],
        entropy_threshold: float = ENTROPY_THRESHOLD,
        burst_window_seconds: float = BURST_WINDOW_SECONDS,
        burst_count_threshold: int = BURST_COUNT_THRESHOLD,
        exclusions: Optional[list[str]] = None,
    ) -> None:
        self._broker = broker
        self._watch_paths = [p for p in watch_paths if os.path.isdir(p)]
        self._entropy_threshold = entropy_threshold
        self._burst_window = burst_window_seconds
        self._burst_count_threshold = burst_count_threshold
        self._exclusions = [e.lower().strip() for e in (exclusions or []) if str(e).strip()]
        self._observer = Observer()
        self._recent_high_entropy: Deque[float] = deque()
        self._recent_callbacks: dict[str, float] = {}
        self.status = "INITIALIZING"
        self.last_heartbeat: Optional[float] = None
        self.last_event_time: Optional[float] = None
        self.files_scanned = 0
        self.burst_alerts_count = 0
        self.dropped_events = 0
        self.error_count = 0
        self.last_error: Optional[str] = None
        self.permission_limits: Optional[str] = None

    def start(self) -> None:
        if not self._watch_paths:
            self.status = "IDLE (NO WATCH PATHS)"
            log.warning("EntropyWatcher: no valid watch paths configured, sensor idle")
            return
        handler = _Handler(self)
        scheduled = 0
        for path in self._watch_paths:
            try:
                self._observer.schedule(handler, path, recursive=True)
                scheduled += 1
            except Exception as exc:
                self.error_count += 1
                self.last_error = str(exc)
                self.permission_limits = f"Watch schedule error on {path}: {exc}"
        if scheduled > 0:
            self._observer.start()
            self.status = "QUIET_HEALTHY"
            self.last_heartbeat = time.time()
            log.info("EntropyWatcher started on %s", self._watch_paths)
        else:
            self.status = "ERROR"

    def update_thresholds(self, entropy_threshold: Optional[float] = None, burst_count_threshold: Optional[int] = None) -> None:
        if entropy_threshold is not None:
            self._entropy_threshold = float(entropy_threshold)
        if burst_count_threshold is not None:
            self._burst_count_threshold = int(burst_count_threshold)

    def update_exclusions(self, exclusions: list[str]) -> None:
        self._exclusions = [str(e).lower().strip() for e in exclusions if str(e).strip()]

    def update_watch_paths(self, watch_paths: list[str]) -> None:
        self._watch_paths = [p for p in watch_paths if os.path.isdir(p)]
        if self._observer.is_alive():
            self._observer.stop()
            self._observer.join(timeout=2)
        self._observer = Observer()
        self.start()

    def stop(self) -> None:
        self.status = "STOPPED"
        if self._observer.is_alive():
            self._observer.stop()
            self._observer.join(timeout=2)

    def get_health(self) -> dict:
        if self.status in ("ACTIVE", "QUIET_HEALTHY") and self._observer.is_alive():
            computed_status = "ACTIVE" if self.last_event_time else "QUIET_HEALTHY"
        else:
            computed_status = self.status
        return {
            "sensor": "EntropyWatcher",
            "status": computed_status,
            "mode": "OS_NATIVE_WATCHDOG",
            "last_heartbeat": round(self.last_heartbeat, 2) if self.last_heartbeat else None,
            "last_event_time": round(self.last_event_time, 2) if self.last_event_time else None,
            "watch_paths": self._watch_paths,
            "exclusions": self._exclusions,
            "entropy_threshold": self._entropy_threshold,
            "burst_count_threshold": self._burst_count_threshold,
            "files_scanned": self.files_scanned,
            "burst_alerts_count": self.burst_alerts_count,
            "dropped_events": self.dropped_events,
            "recent_burst_density": len(self._recent_high_entropy),
            "error_count": self.error_count,
            "last_error": self.last_error,
            "permission_limits": self.permission_limits,
        }

    def handle(self, path: str, kind: str) -> None:
        # Ignore CryptoVeil's own forensic logs/mirrors and transient lock/tmp artifacts
        norm_path = path.replace("\\", "/").lower()
        ignored_tokens = (
            "audit_log.jsonl",
            "checkpoints.jsonl",
            "offhost_evidence",
            "cryptoveil.db",
            "__pycache__",
            ".jsonl",
            ".log",
            ".tmp",
            ".crdownload",
            ".part",
        )
        if any(tok in norm_path for tok in ignored_tokens):
            return
        if any(ex in norm_path for ex in self._exclusions):
            return

        # Consolidate rapid duplicate OS chatter per (path, action) without dropping distinct create->modify writes
        mono_now = time.monotonic()
        cb_key = f"{kind}::{norm_path}"
        last_seen = self._recent_callbacks.get(cb_key, 0.0)
        if (mono_now - last_seen) < 0.35:
            return
        self._recent_callbacks[cb_key] = mono_now
        if len(self._recent_callbacks) > 1000:
            self._recent_callbacks.clear()

        self.last_heartbeat = time.time()
        self.files_scanned += 1
        try:
            with open(path, "rb") as f:
                data = f.read(SAMPLE_BYTES)
        except (OSError, PermissionError) as exc:
            self.error_count += 1
            self.last_error = str(exc)
            return

        entropy = shannon_entropy(data)
        is_high = entropy >= self._entropy_threshold

        burst_triggered = False
        now = time.monotonic()
        mod_rate = None
        if is_high:
            self._recent_high_entropy.append(now)
            while (
                self._recent_high_entropy
                and now - self._recent_high_entropy[0] > self._burst_window
            ):
                self._recent_high_entropy.popleft()

            count = len(self._recent_high_entropy)
            if count > 1:
                elapsed = max(now - self._recent_high_entropy[0], 0.1)
                mod_rate = round(count / elapsed, 2)

            if count >= self._burst_count_threshold:
                burst_triggered = True
                self.burst_alerts_count += 1

        severity = EventSeverity.INFO
        title = "Filesystem Activity"
        if is_high:
            severity = EventSeverity.MEDIUM
            title = "High-Entropy File Activity"
        if burst_triggered:
            severity = EventSeverity.CRITICAL
            # Strictly qualified as per prompt: Ransomware Behavioral Indicator
            title = "Ransomware Behavioral Indicator"

        self.last_event_time = time.time()
        event = FileEntropyEvent(
            severity=severity,
            file_path=path,
            entropy=round(entropy, 3),
            event_kind=kind,
            burst_count=len(self._recent_high_entropy),
            burst_triggered=burst_triggered,
            detection_title=title,
            modification_rate=mod_rate,
        )
        self._broker.publish_threadsafe(event)
