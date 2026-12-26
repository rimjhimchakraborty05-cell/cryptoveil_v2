"""
ws_manager.py — Broadcast fan-out for WebSocket channels with status updates.

Responsibilities:
  - Broadcasts every normalized bus event to connected dashboard clients in real-time.
  - Pushes threat alerts to connected extension clients.
  - Broadcasts connection/disconnection updates to dashboard clients so connection status
    is updated instantly without polling.
"""
from __future__ import annotations

import json
import logging
import time

from fastapi import WebSocket

from ..bus.events import BaseEvent, EventSeverity

log = logging.getLogger("cryptoveil.server.ws")

ALERT_SEVERITIES = {EventSeverity.HIGH, EventSeverity.CRITICAL}


class WebSocketManager:
    def __init__(self) -> None:
        self._clients: dict[str, set[WebSocket]] = {"dashboard": set(), "extension": set()}
        self._last_extension_metadata: dict[str, dict] = {}

    async def connect(self, channel: str, ws: WebSocket) -> None:
        await ws.accept()
        self._clients[channel].add(ws)
        log.info("WebSocket connected: channel=%s total=%d", channel, len(self._clients[channel]))

        # Broadcast connection update to dashboard
        await self._broadcast_status_change(channel, connected=True)

    def disconnect(self, channel: str, ws: WebSocket) -> None:
        self._clients[channel].discard(ws)
        log.info("WebSocket disconnected: channel=%s remaining=%d", channel, len(self._clients[channel]))

        # Broadcast disconnection update to dashboard
        import asyncio
        try:
            loop = asyncio.get_running_loop()
            loop.create_task(self._broadcast_status_change(channel, connected=False))
        except RuntimeError:
            pass

    def counts(self) -> dict[str, int]:
        return {channel: len(clients) for channel, clients in self._clients.items()}

    async def _broadcast_status_change(self, channel: str, connected: bool) -> None:
        status_msg = {
            "topic": "system.connection.status",
            "channel": channel,
            "connected": connected,
            "counts": self.counts(),
            "timestamp": time.time(),
        }
        await self._send_all("dashboard", status_msg)

    async def broadcast_event(self, event: BaseEvent) -> None:
        payload = event.to_normalized_dict() if hasattr(event, "to_normalized_dict") else event.model_dump(mode="json")
        await self._send_all("dashboard", payload)

        if event.severity in ALERT_SEVERITIES:
            push = {
                "push_type": "threat_alert",
                "topic": event.topic,
                "description": getattr(event, "description", None) or getattr(event, "detection_reason", None) or event.topic,
                "severity": event.severity.value if isinstance(event.severity, EventSeverity) else str(event.severity),
            }
            await self._send_all("extension", push)

    async def _send_all(self, channel: str, payload: dict) -> None:
        text = json.dumps(payload)
        dead = []
        for ws in list(self._clients.get(channel, [])):
            try:
                await ws.send_text(text)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self._clients[channel].discard(ws)
