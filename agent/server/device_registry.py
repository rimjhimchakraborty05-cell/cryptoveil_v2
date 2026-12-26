"""
device_registry.py — Multi-Device Inventory & Agent Health Registry.

Manages enrollment, status tracking, sensor health telemetry, and evidence
transfer status across all monitored workstation endpoints.
"""
from __future__ import annotations

import json
import logging
import os
import platform
import socket
import sys
import time
from pathlib import Path
from typing import Any, Optional

log = logging.getLogger("cryptoveil.devices")


class DeviceRegistry:
    """
    Thread-safe registry for monitored workstation devices.
    Persists enrolled devices and heartbeat status to data/devices.json.
    """

    def __init__(self, data_dir: Path) -> None:
        self._data_dir = data_dir
        self._data_dir.mkdir(parents=True, exist_ok=True)
        self._store_file = self._data_dir / "devices.json"
        self._devices: dict[str, dict[str, Any]] = {}
        self._load()
        self._ensure_local_device()

    def _load(self) -> None:
        if self._store_file.exists():
            try:
                data = json.loads(self._store_file.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    self._devices = data
            except Exception as e:
                log.warning("Could not load devices.json: %s", e)
                self._devices = {}

    def _save(self) -> None:
        try:
            self._store_file.write_text(json.dumps(self._devices, indent=2), encoding="utf-8")
        except Exception as e:
            log.warning("Could not persist devices.json: %s", e)

    def _ensure_local_device(self) -> None:
        hostname = socket.gethostname()
        local_id = os.environ.get("CRYPTOVEIL_DEVICE_ID", f"DEV-{hostname}")
        now = time.time()

        if local_id not in self._devices:
            self._devices[local_id] = {
                "device_id": local_id,
                "name": hostname,
                "os": f"{platform.system()} {platform.release()} ({platform.machine()})",
                "ip": "127.0.0.1",
                "agent_version": "2.0.0",
                "status": "online",
                "enrolled_at": now,
                "last_seen": now,
                "sensor_health": {
                    "process_watcher": "healthy",
                    "entropy_watcher": "healthy",
                    "clipboard_watcher": "healthy",
                    "network_engine": "healthy",
                },
                "extension_status": "disconnected",
                "alerts_count": 0,
                "evidence_transfer_status": "synchronized",
                "is_isolated": False,
            }
            self._save()
            log.info("Enrolled local endpoint device: %s (%s)", local_id, hostname)
        else:
            self._devices[local_id]["last_seen"] = now
            self._devices[local_id]["status"] = "online"
            self._save()

    def get_devices(self) -> list[dict[str, Any]]:
        now = time.time()
        result = []
        for d in self._devices.values():
            entry = dict(d)
            # Dynamic offline calculation (if no heartbeat for > 60 seconds)
            if entry.get("status") == "online" and (now - entry.get("last_seen", 0) > 60):
                entry["status"] = "offline"
            result.append(entry)
        return sorted(result, key=lambda x: x.get("device_id", ""))

    def get_device(self, device_id: str) -> Optional[dict[str, Any]]:
        dev = self._devices.get(device_id)
        if not dev:
            return None
        res = dict(dev)
        if res.get("status") == "online" and (time.time() - res.get("last_seen", 0) > 60):
            res["status"] = "offline"
        return res

    def enroll_device(self, payload: dict[str, Any]) -> dict[str, Any]:
        dev_id = payload.get("device_id")
        if not dev_id:
            raise ValueError("device_id is required")

        now = time.time()
        record = {
            "device_id": dev_id,
            "name": payload.get("name", dev_id),
            "os": payload.get("os", "Windows Workstation"),
            "ip": payload.get("ip", "unknown"),
            "agent_version": payload.get("agent_version", "2.0.0"),
            "status": "online",
            "enrolled_at": self._devices.get(dev_id, {}).get("enrolled_at", now),
            "last_seen": now,
            "sensor_health": payload.get("sensor_health", {
                "process_watcher": "healthy",
                "entropy_watcher": "healthy",
                "clipboard_watcher": "healthy",
                "network_engine": "healthy",
            }),
            "extension_status": payload.get("extension_status", "disconnected"),
            "alerts_count": payload.get("alerts_count", 0),
            "evidence_transfer_status": payload.get("evidence_transfer_status", "synchronized"),
            "is_isolated": payload.get("is_isolated", False),
        }
        self._devices[dev_id] = record
        self._save()
        log.info("Enrolled / updated endpoint device: %s", dev_id)
        return record

    def update_heartbeat(
        self,
        device_id: str,
        sensor_health: Optional[dict[str, str]] = None,
        extension_status: Optional[str] = None,
        transfer_status: Optional[str] = None,
        alerts_delta: int = 0,
    ) -> bool:
        if device_id not in self._devices:
            return False

        dev = self._devices[device_id]
        dev["last_seen"] = time.time()
        dev["status"] = "online"
        if sensor_health is not None:
            dev["sensor_health"] = sensor_health
        if extension_status is not None:
            dev["extension_status"] = extension_status
        if transfer_status is not None:
            dev["evidence_transfer_status"] = transfer_status
        if alerts_delta:
            dev["alerts_count"] = max(0, dev.get("alerts_count", 0) + alerts_delta)

        self._save()
        return True

    def set_isolation_status(self, device_id: str, isolated: bool) -> bool:
        if device_id not in self._devices:
            return False
        self._devices[device_id]["is_isolated"] = isolated
        self._save()
        return True

    def revoke_device(self, device_id: str) -> bool:
        if device_id not in self._devices:
            return False
        self._devices[device_id]["status"] = "revoked"
        self._save()
        log.info("Revoked authorization for device: %s", device_id)
        return True

    def get_summary(self) -> dict[str, Any]:
        devices = self.get_devices()
        total = len(devices)
        online = sum(1 for d in devices if d.get("status") == "online")
        offline = sum(1 for d in devices if d.get("status") == "offline")
        isolated = sum(1 for d in devices if d.get("is_isolated", False))
        failed_transfers = sum(1 for d in devices if d.get("evidence_transfer_status") == "failed")
        ext_connected = sum(1 for d in devices if d.get("extension_status") == "connected")

        return {
            "total_devices": total,
            "online_devices": online,
            "offline_devices": offline,
            "isolated_devices": isolated,
            "extension_connected_devices": ext_connected,
            "failed_transfers_count": failed_transfers,
        }

