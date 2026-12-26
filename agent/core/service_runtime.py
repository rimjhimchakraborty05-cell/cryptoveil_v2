"""
service_runtime.py — Transport-independent CryptoVeil core service engine.

Runs inside CryptoVeilAgent Windows Service (or headless test harness without HTTP/TCP).
Owns the EventBroker, OS sensors, detection engines, AuditLogger, SQLite store,
ReportScheduler, OffHost retry worker, and Named Pipe RPC/subscription dispatch.
"""
from __future__ import annotations

import asyncio
import base64
import copy
import hashlib
import json
import logging
import os
import platform
import re
import socket
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional

from ..bus.event_bus import EventBroker
from ..bus.events import (
    BaseEvent,
    BrowserTelemetryEvent,
    ClipboardChangedEvent,
    ClipboardSwapEvent,
    EventSeverity,
)
from ..engines.correlation_engine import CorrelationEngine
from ..engines.mitre_engine import MitreEngine
from ..engines.network_engine import NetworkEngine
from ..engines.rule_manager import RuleManager
from ..forensics.audit_logger import AuditLogger
from ..forensics.off_host_store import OffHostStore
from ..reports.export import to_csv_bytes, to_json_bytes, to_pdf_bytes
from ..reports.report_generator import generate_report
from ..reports.scheduler import ReportScheduler
from ..reports.store import ReportStore
from ..sensors.browser_profiles import BrowserProfileScanner
from ..sensors.clipboard_watcher import ClipboardWatcher
from ..sensors.entropy_watcher import EntropyWatcher
from ..sensors.process_watcher import ProcessWatcher
from .cookie_schema import normalize_cookie_audit_payload, sanitize_host
from .ipc_pipe import PROTOCOL_VERSION, PipeCallerContext, WindowsNamedPipeServer
from .paths import CryptoVeilPaths, ensure_service_directories, resolve_paths
from .security import SecurityController
from .storage import CryptoVeilStore

log = logging.getLogger("cryptoveil.service.runtime")

VALID_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _strip_sensitive_event_fields(ev: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(ev)
    for secret_key in ("token", "installation_credential", "credential", "password", "cookie_value", "raw_clipboard", "namesPreview", "principal_id"):
        out.pop(secret_key, None)
    if isinstance(out.get("detail"), dict):
        for k in ("token", "installation_credential", "namesPreview", "cookie_value"):
            out["detail"].pop(k, None)
    return out


class CryptoVeilRuntime:
    def __init__(
        self,
        paths: Optional[CryptoVeilPaths] = None,
        *,
        enable_watchers: bool = True,
        pipe_name: Optional[str] = None,
    ) -> None:
        self.paths = paths or resolve_paths()
        ensure_service_directories(self.paths)
        self.enable_watchers = enable_watchers
        self.pipe_name_override = pipe_name

        self.store = CryptoVeilStore(self.paths.db_path)
        self.security = SecurityController(self.store)

        self.broker = EventBroker()
        self.off_host = OffHostStore(
            self.paths.offhost_dir,
            config_path=self.paths.program_data_dir / "offhost_config.json",
            store=self.store,
        )
        checkpoint_interval = int(self.store.get_setting("checkpoint_interval", 25))
        self.audit_logger = AuditLogger(
            self.broker,
            self.paths.audit_dir,
            self.off_host,
            checkpoint_interval=checkpoint_interval,
            keys_dir=self.paths.keys_dir,
            seals_dir=self.paths.seals_dir,
            trusted_key_store=self.store,
        )
        self.rule_manager = RuleManager(self.paths.program_data_dir, self.paths.rules_path)
        self.mitre_engine = MitreEngine(self.broker, self.paths.rules_path, self.rule_manager)
        self.network_engine = NetworkEngine(self.broker)
        self.process_watcher = ProcessWatcher(self.broker)
        self.entropy_watcher = EntropyWatcher(
            self.broker,
            self._load_configured_watch_paths(),
            entropy_threshold=float(self.store.get_setting("entropy_threshold", 7.2)),
            burst_count_threshold=int(self.store.get_setting("burst_count_threshold", 8)),
            burst_window_seconds=float(self.store.get_setting("burst_window_seconds", 20.0)),
            exclusions=list(self.store.get_setting("watch_exclusions", [])),
        )
        self.clipboard_watcher = ClipboardWatcher(self.broker, service_session_only=True)
        self.correlation_engine = CorrelationEngine(self.broker, self.paths.program_data_dir)
        self.report_store = ReportStore(self.paths.reports_dir)
        self.scheduler = ReportScheduler(self.audit_logger, self.report_store)

        # Policies manager reused cleanly in ProgramData
        from .policies import PolicyManager
        self.policy_manager = PolicyManager(self.paths.program_data_dir)

        self.start_time = time.time()
        self.device_id = self.store.get_setting("device_id") or os.environ.get("CRYPTOVEIL_DEVICE_ID") or f"DEV-{socket.gethostname()}"
        self.store.set_setting("device_id", self.device_id, "system")
        self._binary_sha256 = self._compute_binary_fingerprint()
        self._disconnect_stats: dict[str, Any] = {
            "pipe_disconnects": 0,
            "companion_disconnects": 0,
            "browser_disconnects": 0,
            "replay_gaps": 0,
            "last_disconnect_reason": None,
            "last_disconnect_at": None,
            "last_gap_at": None,
        }

        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._pipe_server: Optional[WindowsNamedPipeServer] = None
        self._subscriptions: dict[str, dict[str, Any]] = {}  # connection_id -> {session_token, send_fn, cursor}
        self._active_host_sessions: dict[str, str] = {}  # binding_id -> newest Native Messaging host_session_id
        self._active_companion_conn_id: Optional[str] = None
        self._offhost_task: Optional[asyncio.Task] = None
        self._companion_clipboard_state: dict[str, Any] = {
            "status": "USER_SESSION_UNAVAILABLE",
            "mode": "DELEGATED_TO_TRAY_COMPANION",
            "changes_detected": 0,
            "hijacks_detected": 0,
            "last_heartbeat": None,
            "last_observation": None,
            "last_error": "Interactive desktop tray companion not connected.",
        }
        self._running = False

    def _compute_binary_fingerprint(self) -> str:
        try:
            exe = Path(sys.executable)
            if exe.exists() and exe.is_file():
                h = hashlib.sha256()
                with exe.open("rb") as f:
                    for chunk in iter(lambda: f.read(65536), b""):
                        h.update(chunk)
                return h.hexdigest().upper()
        except Exception:
            pass
        return "Unavailable"

    def _load_configured_watch_paths(self) -> list[str]:
        saved = self.store.get_setting("watch_paths", None)
        if isinstance(saved, list) and saved:
            return [str(p) for p in saved]
        paths = [str(self.paths.watch_dir)]
        self.store.set_setting("watch_paths", paths, "system")
        return paths

    async def start(self) -> None:
        self._loop = asyncio.get_running_loop()
        self.broker.set_loop(self._loop)

        # Register current public signing key in trusted key history
        self.store.register_trusted_key(
            self.audit_logger._public_key_hex,
            label="Installed Service Ed25519 Key",
            is_current=True,
        )

        # Subscribe SQLite durability BEFORE audit_logger checkpoint notifications
        self.broker.subscribe("*", self._persist_event_to_sqlite)
        self.broker.subscribe("sensor.filesystem.entropy", self._on_filesystem_rule_eval)
        self.audit_logger.attach()
        self.mitre_engine.attach()
        self.correlation_engine.attach()

        # Recover any missed UTC daily seals at startup
        await asyncio.to_thread(self.audit_logger.recover_missed_daily_seals)

        if self.enable_watchers:
            self.process_watcher.start()
            self.network_engine.start()
            self.entropy_watcher.start()
            self.scheduler.start()

        self._running = True
        self._offhost_task = asyncio.create_task(self._offhost_retry_loop())

        if os.name == "nt":
            self._pipe_server = WindowsNamedPipeServer(
                loop=self._loop,
                rpc_handler=self.handle_rpc,
                on_disconnect=self._on_pipe_disconnect,
                pipe_name=self.pipe_name_override,
            )
            self._pipe_server.start()

        log.info("CryptoVeilRuntime started (device=%s, program_data=%s)", self.device_id, self.paths.program_data_dir)

    async def stop(self) -> None:
        self._running = False
        if self._offhost_task:
            self._offhost_task.cancel()
        if self._pipe_server:
            self._pipe_server.stop()
        if self.enable_watchers:
            for coro_fn in (self.process_watcher.stop, self.network_engine.stop, self.scheduler.stop):
                try:
                    await coro_fn()
                except Exception as exc:
                    log.warning("Shutdown stop error: %s", exc)
            try:
                self.entropy_watcher.stop()
            except Exception as exc:
                log.warning("Entropy watcher stop error: %s", exc)
        await self.broker.shutdown()
        self.store.close()
        log.info("CryptoVeilRuntime shut down cleanly")

    def _on_pipe_disconnect(self, connection_id: str) -> None:
        had_sub = self._subscriptions.pop(connection_id, None) is not None
        if had_sub:
            self._disconnect_stats["pipe_disconnects"] += 1
            self._disconnect_stats["last_disconnect_reason"] = "Subscribed desktop pipe closed"
            self._disconnect_stats["last_disconnect_at"] = time.time()
        if connection_id == self._active_companion_conn_id:
            self._active_companion_conn_id = None
            self._companion_clipboard_state["status"] = "USER_SESSION_UNAVAILABLE"
            self._companion_clipboard_state["last_error"] = "Interactive desktop tray companion disconnected or exited."
            self._disconnect_stats["companion_disconnects"] += 1
            self._disconnect_stats["last_disconnect_reason"] = "Desktop companion disconnected"
            self._disconnect_stats["last_disconnect_at"] = time.time()

    async def _on_filesystem_rule_eval(self, event: BaseEvent) -> None:
        file_path = str(getattr(event, "file_path", "") or "")
        if not file_path:
            return
        matched = self.rule_manager.evaluate_entropy(
            file_path=file_path,
            entropy=float(getattr(event, "entropy", 0.0) or 0.0),
            burst_triggered=bool(getattr(event, "burst_triggered", False)),
        )
        if not matched:
            return
        from pathlib import Path as _P
        from ..bus.events import EventSeverity, MitreAlertEvent

        sev_map = {
            "critical": EventSeverity.CRITICAL,
            "high": EventSeverity.HIGH,
            "medium": EventSeverity.MEDIUM,
            "low": EventSeverity.LOW,
        }
        is_val = bool(matched.get("is_validation", False))
        fname = _P(file_path).name
        alert = MitreAlertEvent(
            severity=sev_map.get(str(matched.get("severity", "medium")).lower(), EventSeverity.MEDIUM),
            is_simulated=is_val,
            mitre_id=str(matched.get("mitre_id") or "T1005"),
            mitre_name=str(matched.get("mitre_name") or matched.get("name") or "File Rule Match"),
            description=f"{matched.get('description') or matched.get('name')} (matched {fname})",
            detection_reason=f"Matched rule {matched['id']} ({'Validation' if is_val else 'Live'}): {fname}",
            pid=0,
            process_name=fname,
            parent_name="filesystem_watcher",
            cmdline=file_path,
            rule_id=str(matched["id"]),
        )
        await self.broker.publish(alert)

    async def _offhost_retry_loop(self) -> None:
        while self._running:
            try:
                await asyncio.to_thread(self.off_host.process_retry_queue)
            except Exception as exc:
                log.debug("Offhost retry pass error: %s", exc)
            await asyncio.sleep(5.0)

    # ── Durable Event Ingestion & Push Dispatch ──────────────────────────────

    async def _persist_event_to_sqlite(self, event: BaseEvent) -> None:
        norm = event.to_normalized_dict() if hasattr(event, "to_normalized_dict") else event.model_dump(mode="json")
        topic = norm.get("event_type") or norm.get("topic") or "event.base"

        if topic.startswith("forensics.checkpoint"):
            # Notify subscribed UIs of new checkpoint commitment without leaking other accounts' details
            self._broadcast_checkpoint_notification(norm)
            return

        received_at = time.time()
        norm["received_at"] = received_at
        scope_type = "browser" if topic.startswith("browser.") else "device"
        binding_id = str(getattr(event, "binding_id", "") or norm.get("binding_id") or "")
        principal_id = str(getattr(event, "principal_id", "") or norm.get("principal_id") or "")

        if scope_type == "browser" and not binding_id:
            # Strict fail-closed: never store unbound browser telemetry into a shared bucket
            log.warning("Dropped unbound browser event %s without binding_id", norm.get("event_id"))
            return

        clean_payload = _strip_sensitive_event_fields(norm)
        clean_payload["scope_type"] = scope_type
        if binding_id:
            clean_payload["binding_id"] = binding_id
        clean_payload["origin"] = "validation" if norm.get("is_simulated") else "live"

        cursor, inserted = self.store.insert_event_idempotent(
            event_id=str(clean_payload["event_id"]),
            scope_type=scope_type,
            binding_id=binding_id,
            principal_id=principal_id,
            device_id=str(clean_payload.get("device_id") or self.device_id),
            source=str(clean_payload.get("source") or "unknown"),
            event_type=str(topic),
            severity=str(clean_payload.get("severity") or "info").lower(),
            origin=clean_payload["origin"],
            occurred_at=float(clean_payload.get("timestamp") or received_at),
            received_at=received_at,
            reason=str(clean_payload.get("detection_reason") or ""),
            finding_limits=str(clean_payload.get("finding_limits") or ""),
            payload=clean_payload,
            mitre_id=clean_payload.get("mitre_id"),
            mitre_name=clean_payload.get("mitre_name"),
            audit_seq=norm.get("audit_seq"),
        )
        if not inserted:
            return

        clean_payload["stream_cursor"] = cursor
        self._push_event_to_subscribers(clean_payload, scope_type, binding_id)

    def _push_event_to_subscribers(self, payload: dict[str, Any], scope_type: str, binding_id: str) -> None:
        if not self._subscriptions:
            return
        for conn_id, sub in list(self._subscriptions.items()):
            sess = self.security.validate_session(sub.get("session_token"), caller_sid=sub.get("caller_sid", ""))
            if not sess:
                self._subscriptions.pop(conn_id, None)
                continue
            active_binding = self.store.get_active_pairing_for_principal(sess["principal_id"])
            allowed = False
            if scope_type == "browser":
                allowed = bool(active_binding and active_binding["binding_id"] == binding_id)
            else:
                allowed = bool(sess.get("device_authorized"))
            if not allowed:
                continue
            ok = sub["send_fn"]({
                "version": PROTOCOL_VERSION,
                "type": "event_push",
                "event": payload,
            })
            if not ok:
                self._subscriptions.pop(conn_id, None)

    def _broadcast_checkpoint_notification(self, cp_norm: dict[str, Any]) -> None:
        for conn_id, sub in list(self._subscriptions.items()):
            sess = self.security.validate_session(sub.get("session_token"), caller_sid=sub.get("caller_sid", ""))
            if not sess:
                continue
            if not (sess.get("device_authorized") or sess.get("role") in ("Administrator", "Security Analyst")):
                continue
            sub["send_fn"]({
                "version": PROTOCOL_VERSION,
                "type": "checkpoint_committed",
                "checkpoint_seq": cp_norm.get("checkpoint_seq"),
                "merkle_root": cp_norm.get("merkle_root"),
                "timestamp": cp_norm.get("timestamp"),
            })

    def _notify_bridge_state(self, binding_id: str, bridge_state: str) -> None:
        if not self._subscriptions or not binding_id:
            return
        for conn_id, sub in list(self._subscriptions.items()):
            sess = self.security.validate_session(sub.get("session_token"), caller_sid=sub.get("caller_sid", ""))
            if not sess:
                continue
            active_binding = self.store.get_active_pairing_for_principal(sess["principal_id"])
            if not active_binding or active_binding.get("binding_id") != binding_id:
                continue
            ok = sub["send_fn"]({
                "version": PROTOCOL_VERSION,
                "type": "bridge_state_changed",
                "binding_id": binding_id,
                "state": bridge_state,
            })
            if not ok:
                self._subscriptions.pop(conn_id, None)

    # ── RPC Authorization & Dispatch ─────────────────────────────────────────

    def _require_session(self, caller: PipeCallerContext, req: dict[str, Any]) -> dict[str, Any]:
        token = req.get("session_token")
        sess = self.security.validate_session(token, caller_sid=caller.windows_sid)
        if not sess:
            raise PermissionError("Authentication required: valid CryptoVeil session missing or expired.")
        return sess

    def _require_admin(self, session: dict[str, Any]) -> None:
        if session.get("role") != "Administrator":
            raise PermissionError("Administrator privilege required for this operation.")

    def _require_device_scope(self, session: dict[str, Any]) -> None:
        if not session.get("device_authorized"):
            raise PermissionError("Device evidence requires explicit device authorization.")

    async def handle_rpc(
        self,
        caller: PipeCallerContext,
        req: dict[str, Any],
        send_fn: Callable[[dict[str, Any]], bool],
    ) -> dict[str, Any]:
        op = str(req.get("op") or "").strip()
        params = req.get("params") if isinstance(req.get("params"), dict) else {}
        req_id = req.get("request_id")

        req_ver = req.get("version")
        if req_ver is not None and int(req_ver) != PROTOCOL_VERSION:
            return {
                "version": PROTOCOL_VERSION,
                "request_id": req_id,
                "ok": False,
                "error": {"code": "version_mismatch", "message": f"Protocol v{req_ver} incompatible with service v{PROTOCOL_VERSION}."},
            }

        try:
            data = await self._dispatch_op(caller, req, op, params, send_fn)
            return {"version": PROTOCOL_VERSION, "request_id": req_id, "ok": True, "data": data}
        except PermissionError as exc:
            return {
                "version": PROTOCOL_VERSION,
                "request_id": req_id,
                "ok": False,
                "error": {"code": "unauthorized", "message": str(exc)},
            }
        except ValueError as exc:
            return {
                "version": PROTOCOL_VERSION,
                "request_id": req_id,
                "ok": False,
                "error": {"code": "invalid_request", "message": str(exc)},
            }
        except LookupError as exc:
            return {
                "version": PROTOCOL_VERSION,
                "request_id": req_id,
                "ok": False,
                "error": {"code": "not_found", "message": str(exc)},
            }
        except Exception as exc:
            log.exception("Unhandled RPC op=%s error", op)
            return {
                "version": PROTOCOL_VERSION,
                "request_id": req_id,
                "ok": False,
                "error": {"code": "internal_error", "message": str(exc)},
            }

    async def _dispatch_op(
        self,
        caller: PipeCallerContext,
        req: dict[str, Any],
        op: str,
        params: dict[str, Any],
        send_fn: Callable[[dict[str, Any]], bool],
    ) -> dict[str, Any]:
        # ── Unauthenticated / Pre-Auth Service Status & Login ─────────────────
        if op == "system.ping":
            return {
                "service": "CryptoVeilAgent",
                "version": "2.0.2",
                "protocol_version": PROTOCOL_VERSION,
                "setup_required": self.security.is_setup_required(),
                "uptime_seconds": round(time.time() - self.start_time, 1),
            }

        if op == "system.status":
            stats = self.audit_logger.stats()
            return {
                "service": "CryptoVeilAgent",
                "uptime_seconds": round(time.time() - self.start_time, 1),
                "event_count": stats["total_events"],
                "checkpoints": stats["checkpoints"],
                "pending_in_batch": stats["pending_in_batch"],
            }

        if op == "system.dead_letters":
            return {"dead_letters": self.broker.dead_letters()}

        if op == "system.diagnostic_snapshot":
            sess = self.security.validate_session(req.get("session_token"), caller_sid=caller.windows_sid)
            if not sess:
                return {
                    "authenticated": False,
                    "sign_in_guidance": "No authenticated desktop session active. Click 'Sign In' (or 'Enroll Admin') in the top-right header, sign in normally, then return to Settings > System Health and click 'Refresh System Diagnostics'.",
                }
            active_p = self.store.get_active_pairing_for_principal(sess["principal_id"])
            bid = active_p["binding_id"] if active_p else None
            inc_dev = bool(sess.get("device_authorized"))
            audit_stats = self.audit_logger.stats()
            off_st = self.off_host.get_status()
            cur_sum = self.store.get_cursor_summary(binding_id=bid, include_device=inc_dev)

            def _redact_sensor(raw_h: Optional[dict[str, Any]]) -> dict[str, Any]:
                h = raw_h or {}
                out = {
                    "status": h.get("status") or "UNAVAILABLE",
                    "mode": h.get("mode") or "UNKNOWN",
                    "last_heartbeat": h.get("last_heartbeat"),
                    "last_success": h.get("last_successful_scan") or h.get("last_observation") or h.get("last_event_time") or h.get("last_heartbeat"),
                    "error_count": int(h.get("error_count") or 0),
                    "last_error": str(h.get("last_error") or "") or None,
                    "dropped_events": int(h.get("dropped_events") or 0),
                }
                if "recovery_guidance" in h and h["recovery_guidance"]:
                    out["recovery_guidance"] = str(h["recovery_guidance"])
                return out

            sensors_payload: dict[str, Any] = {}
            if inc_dev:
                sensors_payload = {
                    "process": _redact_sensor(self.process_watcher.get_health()),
                    "filesystem": _redact_sensor(self.entropy_watcher.get_health()),
                    "clipboard": _redact_sensor(self._companion_clipboard_state),
                    "network": _redact_sensor(self.network_engine.get_health()),
                }

            return {
                "authenticated": True,
                "collected_at": time.time(),
                "scope": {"role": sess.get("role"), "device_authorized": inc_dev, "has_browser_pairing": bool(active_p)},
                "build_fingerprint": {
                    "version": "2.0.2",
                    "protocol_version": PROTOCOL_VERSION,
                    "ui_bundle": "UI-v2-Pipe-Build-2.0.2",
                    "exe_name": Path(sys.executable).name,
                    "exe_sha256_prefix": self._binary_sha256[:12],
                    "python_version": platform.python_version(),
                    "os": platform.platform(),
                    "arch": platform.machine(),
                },
                "service_state": {
                    "service": "CryptoVeilAgent",
                    "pid": os.getpid(),
                    "uptime_seconds": round(time.time() - self.start_time, 1),
                    "transport": "Named Pipe",
                },
                "sensors": sensors_payload,
                "bridge": {
                    "state": active_p.get("connection_state", "disconnected") if active_p else "unpaired",
                    "pair_ref": active_p.get("pair_ref") if active_p else None,
                    "browser_name": active_p.get("browser_name") if active_p else None,
                    "last_heartbeat": active_p.get("last_heartbeat") if active_p else None,
                    "last_event_at": active_p.get("last_event_at") if active_p else None,
                },
                "disconnections": dict(self._disconnect_stats),
                "pending_work": {
                    "pending_in_batch": int(audit_stats.get("pending_in_batch") or 0),
                    "checkpoints": int(audit_stats.get("checkpoints") or 0),
                    "total_audit_events": int(audit_stats.get("total_events") or 0),
                    "offhost_pending_queue": int(off_st.get("pending_queue") or off_st.get("offhost_pending_queue") or 0),
                    "offhost_transferred": int(off_st.get("total_transferred") or 0),
                    "offhost_failed": int(off_st.get("total_failed") or 0),
                    "is_genuinely_offhost": bool(off_st.get("is_genuinely_offhost")),
                    "dead_letters": len(self.broker.dead_letters()),
                },
                "cursors": {
                    **cur_sum,
                    "replay_gaps": int(self._disconnect_stats.get("replay_gaps") or 0),
                    "last_gap_at": self._disconnect_stats.get("last_gap_at"),
                },
            }

        if op == "auth.status":
            sess = self.security.validate_session(req.get("session_token"), caller_sid=caller.windows_sid)
            return {
                "setup_required": self.security.is_setup_required(),
                "authenticated": bool(sess),
                "windows_account": caller.windows_account or "Unknown",
                "windows_admin_token": caller.is_windows_admin,
                "user": {
                    "masked_label": sess["masked_label"],
                    "role": sess["role"],
                    "device_authorized": bool(sess["device_authorized"]),
                    "is_admin": sess["role"] == "Administrator",
                } if sess else None,
            }

        if op == "auth.setup_initial_admin":
            created = self.security.enroll_initial_admin(
                username=str(params.get("username") or ""),
                password=str(params.get("password") or ""),
                caller_windows_sid=caller.windows_sid,
                caller_is_windows_admin=caller.is_windows_admin,
                device_authorized=True,
            )
            sess = self.security.login_with_password(
                str(params.get("username") or ""),
                str(params.get("password") or ""),
                caller_sid=caller.windows_sid,
            )
            return {"created": created, "session": sess}

        if op == "auth.login":
            return self.security.login_with_password(
                str(params.get("username") or ""),
                str(params.get("password") or ""),
                caller_sid=caller.windows_sid,
            )

        if op == "auth.login_windows":
            sess = self.security.login_with_windows_sid(caller.windows_sid)
            if not sess:
                raise PermissionError("Current Windows account is not mapped to an enrolled CryptoVeil user.")
            return sess

        if op == "auth.logout":
            tok = str(req.get("session_token") or "")
            sess = self.security.validate_session(tok, caller_sid=caller.windows_sid)
            if sess:
                pid = sess["principal_id"]
                for cid, sub in list(self._subscriptions.items()):
                    s2 = self.store.get_valid_session(sub.get("session_token") or "")
                    if not s2 or s2["principal_id"] == pid:
                        self._subscriptions.pop(cid, None)
            self._subscriptions.pop(caller.connection_id, None)
            if caller.connection_id == self._active_companion_conn_id or sess:
                self._active_companion_conn_id = None
                self._companion_clipboard_state["status"] = "USER_SESSION_UNAVAILABLE"
                self._companion_clipboard_state["last_error"] = "User signed out of desktop session."
            return self.security.logout(tok)

        # ── Native Messaging Extension Handshake / Telemetry (No Desktop Session Needed) ──
        if op == "extension.complete_pairing":
            res = self.security.complete_pairing_handshake(
                challenge_id=str(params.get("challenge_id") or ""),
                one_time_code=str(params.get("one_time_code") or ""),
                browser_name=str(params.get("browser_name") or "Chrome"),
                extension_id=str(params.get("extension_id") or ""),
                extension_origin=str(params.get("extension_origin") or ""),
            )
            if res.get("binding_id"):
                self._notify_bridge_state(str(res["binding_id"]), "Connected")
            return res

        if op in ("extension.hello", "extension.heartbeat", "extension.ingest_events", "extension.disconnect"):
            binding = self.security.authenticate_extension(
                binding_id=str(params.get("binding_id") or ""),
                installation_credential=str(params.get("installation_credential") or ""),
                extension_origin=str(params.get("extension_origin") or ""),
            )
            bid = binding["binding_id"]
            host_sid = str(params.get("host_session_id") or "").strip()
            if op == "extension.disconnect":
                active_sid = self._active_host_sessions.get(bid)
                if host_sid and active_sid and host_sid != active_sid:
                    return {"ok": True, "binding_id": bid, "ignored_stale_disconnect": True, "state": "Connected"}
                if active_sid == host_sid or not host_sid:
                    self._active_host_sessions.pop(bid, None)
                self.store.set_pairing_state(bid, "disconnected")
                self._notify_bridge_state(bid, "Disconnected")
                self._disconnect_stats["browser_disconnects"] += 1
                self._disconnect_stats["last_disconnect_reason"] = "Browser Native Messaging host closed"
                self._disconnect_stats["last_disconnect_at"] = time.time()
                return {"ok": True, "binding_id": bid, "state": "Disconnected"}
            if host_sid:
                self._active_host_sessions[bid] = host_sid
            if op == "extension.hello":
                self.store.touch_pairing_heartbeat(bid)
                self._notify_bridge_state(bid, "Connected")
                return {
                    "type": "auth_success",
                    "binding_id": bid,
                    "pair_ref": binding["pair_ref"],
                    "masked_account": binding["masked_principal"],
                    "browser_name": binding["browser_name"],
                    "scopes": binding["scopes"],
                }
            if op == "extension.heartbeat":
                self.store.touch_pairing_heartbeat(bid)
                return {"ok": True, "binding_id": bid, "server_time": time.time()}

            # extension.ingest_events
            events_in = params.get("events") if isinstance(params.get("events"), list) else []
            accepted_ids: list[str] = []
            for raw_ev in events_in[:100]:
                if not isinstance(raw_ev, dict):
                    continue
                ev_id = str(raw_ev.get("event_id") or uuid.uuid4())
                kind = str(raw_ev.get("type") or raw_ev.get("event_kind") or "site_visit")
                domain = sanitize_host(raw_ev.get("domain") or raw_ev.get("hostname") or raw_ev.get("aiDomain"))
                detail = copy.deepcopy(raw_ev.get("detail") if isinstance(raw_ev.get("detail"), dict) else raw_ev)

                if kind == "cookie_audit":
                    normalized_ck = normalize_cookie_audit_payload({**detail, "domain": domain})
                    self.store.insert_cookie_audit(bid, normalized_ck.model_dump(mode="json"))
                    detail = normalized_ck.model_dump(mode="json")

                ev_obj = BrowserTelemetryEvent(
                    event_id=ev_id,
                    device_id=self.device_id,
                    timestamp=float(raw_ev.get("occurred_at") or raw_ev.get("ts") or time.time()),
                    severity=self._severity_for_browser_event(kind, raw_ev),
                    event_kind=kind,
                    hostname=domain,
                    trust_score=raw_ev.get("trust_score") if isinstance(raw_ev.get("trust_score"), int) else raw_ev.get("score"),
                    browser_name=binding["browser_name"],
                    detection_reason=str(raw_ev.get("detection_reason") or detail.get("primary_reason") or f"Browser {kind}"),
                    detail=detail,
                    binding_id=bid,
                    principal_id=binding["principal_id"],
                )

                # Durable commit (audit chain + SQLite cursor) BEFORE acknowledging delivery
                await self.audit_logger._on_event(ev_obj)
                audit_seq = self.audit_logger.find_seq_by_event_id(ev_id)
                if audit_seq is not None:
                    ev_obj.audit_seq = audit_seq
                await self._persist_event_to_sqlite(ev_obj)
                await self.correlation_engine.process_event(ev_obj)
                accepted_ids.append(ev_id)

            self.store.touch_pairing_heartbeat(bid, accepted_event=bool(accepted_ids))
            return {"accepted_ids": accepted_ids, "count": len(accepted_ids)}

        # ── Authenticated Desktop Session Operations Below ─────────────────────
        session = self._require_session(caller, req)
        active_pairing = self.store.get_active_pairing_for_principal(session["principal_id"])
        binding_id = active_pairing["binding_id"] if active_pairing else None
        include_device = bool(session.get("device_authorized"))

        if op == "auth.create_user":
            self._require_admin(session)
            return self.security.create_user(
                session,
                username=str(params.get("username") or ""),
                password=str(params.get("password") or ""),
                role=str(params.get("role") or "User"),
                windows_sid=params.get("windows_sid"),
                device_authorized=bool(params.get("device_authorized", False)),
            )

        if op == "bridge.current":
            host_ok = self.paths.browser_host_exe.exists()
            return self.security.build_current_bridge_view(session, host_installed=host_ok)

        if op == "bridge.pairing_initiate":
            return self.security.initiate_pairing_challenge(
                session=session,
                browser_name=str(params.get("browser_name") or "Google Chrome"),
                extension_id=str(params.get("extension_id") or ""),
            )

        if op == "bridge.unpair":
            res = self.security.revoke_pairing(session, params.get("binding_id"))
            revoked_bid = res.get("binding_id")
            if revoked_bid:
                for cid, sub in list(self._subscriptions.items()):
                    s2 = self.store.get_valid_session(sub.get("session_token") or "")
                    if s2 and s2["principal_id"] == session["principal_id"]:
                        sub["send_fn"]({"version": PROTOCOL_VERSION, "type": "session_revoked", "binding_id": revoked_bid})
                        self._subscriptions.pop(cid, None)
            return res

        if op == "bridge.activity":
            if not binding_id:
                raise PermissionError("Account-specific activity unavailable. Pairing verification required.")
            limit = min(int(params.get("limit") or 150), 500)
            after_cursor = int(params.get("after_cursor") or 0)
            data = self.store.query_scoped_events(
                binding_id=binding_id,
                include_device=False,
                after_cursor=after_cursor,
                limit=limit,
                include_simulated=bool(params.get("include_simulated", False)),
            ) if after_cursor > 0 else self.store.query_latest_scoped_events(
                binding_id=binding_id,
                include_device=False,
                limit=limit,
                include_simulated=bool(params.get("include_simulated", False)),
            )
            cookie_audits = self.store.get_latest_cookie_audits(binding_id, limit=8)
            return {**data, "binding_id": binding_id, "cookie_audits": cookie_audits}

        if op == "events.subscribe":
            after_cursor = int(params.get("after_cursor") or 0)
            self._subscriptions[caller.connection_id] = {
                "session_token": req.get("session_token"),
                "caller_sid": caller.windows_sid,
                "send_fn": send_fn,
            }
            snap = self.store.query_scoped_events(
                binding_id=binding_id,
                include_device=include_device,
                after_cursor=after_cursor,
                limit=min(int(params.get("limit") or 200), 500),
                include_simulated=bool(params.get("include_simulated", False)),
            )
            if snap.get("gap_detected"):
                self._disconnect_stats["replay_gaps"] += 1
                self._disconnect_stats["last_gap_at"] = time.time()
            return {"subscribed": True, **snap}

        if op == "events.query":
            after_cursor = int(params.get("after_cursor") or 0)
            limit = min(int(params.get("limit") or 200), 500)
            snap = self.store.query_scoped_events(
                binding_id=binding_id,
                include_device=include_device,
                after_cursor=after_cursor,
                limit=limit,
                include_simulated=bool(params.get("include_simulated", False)),
            )
            if snap.get("gap_detected"):
                self._disconnect_stats["replay_gaps"] += 1
                self._disconnect_stats["last_gap_at"] = time.time()
            return snap

        if op == "desktop.companion_state":
            self._require_device_scope(session)
            raw_state = str(params.get("status") or "USER_SESSION_UNAVAILABLE").upper()
            reason = str(params.get("reason") or "")
            now_ts = time.time()
            if raw_state == "ACTIVE_COMPANION":
                self._active_companion_conn_id = caller.connection_id
                self._companion_clipboard_state["status"] = "ACTIVE_COMPANION"
                self._companion_clipboard_state["last_heartbeat"] = now_ts
                self._companion_clipboard_state["last_error"] = None
            else:
                if caller.connection_id == self._active_companion_conn_id:
                    self._active_companion_conn_id = None
                self._companion_clipboard_state["status"] = "USER_SESSION_UNAVAILABLE"
                self._companion_clipboard_state["last_error"] = reason or "Interactive user session unavailable."
            return {"ok": True, "clipboard_sensor": self._companion_clipboard_state}

        if op == "clipboard.submit_hash":
            self._require_device_scope(session)
            # Only hashes & metadata accepted — raw clipboard text is rejected if ever sent
            if "content" in params or "text" in params or "raw_text" in params:
                raise ValueError("Raw clipboard contents are never permitted in CryptoVeil IPC.")
            c_hash = str(params.get("content_hash") or "")
            if len(c_hash) != 64:
                raise ValueError("Valid SHA-256 content_hash required.")
            prev_hash = params.get("previous_hash")
            delta_ms = params.get("delta_ms")
            is_swap = bool(params.get("was_swapped"))
            now_ts = time.time()
            self._active_companion_conn_id = caller.connection_id
            self._companion_clipboard_state["status"] = "ACTIVE_COMPANION"
            self._companion_clipboard_state["last_heartbeat"] = now_ts
            self._companion_clipboard_state["last_observation"] = now_ts
            self._companion_clipboard_state["last_error"] = None
            self._companion_clipboard_state["changes_detected"] += 1
            if is_swap:
                self._companion_clipboard_state["hijacks_detected"] += 1
                ev = ClipboardSwapEvent(
                    device_id=self.device_id,
                    expected_hash=str(prev_hash or ("0" * 64)),
                    observed_hash=c_hash,
                    delta_ms=float(delta_ms) if delta_ms is not None else None,
                )
            else:
                ev = ClipboardChangedEvent(
                    device_id=self.device_id,
                    content_hash=c_hash,
                    content_length=int(params.get("content_length") or 0),
                    previous_hash=str(prev_hash) if prev_hash else None,
                    delta_ms=float(delta_ms) if delta_ms is not None else None,
                )
            await self.broker.publish(ev)
            return {"accepted": True, "event_id": ev.event_id}

        if op == "sensors.health":
            self._require_device_scope(session)
            return {
                "process_sensor": self.process_watcher.get_health(),
                "filesystem_sensor": self.entropy_watcher.get_health(),
                "clipboard_sensor": self._companion_clipboard_state,
                "network_sensor": self.network_engine.get_health(),
                "forensic_logger": self.audit_logger.stats(),
                "dead_letters": len(self.broker.dead_letters()),
            }

        if op == "processes.active":
            self._require_device_scope(session)
            procs = self.process_watcher.get_known_processes()
            return {"processes": procs, "count": len(procs)}

        if op == "processes.graph":
            self._require_device_scope(session)
            return self.mitre_engine.graph()

        if op == "forensics.events_chain":
            # Authorize rows strictly to caller's scope before returning
            chain = self.audit_logger.get_events(limit=min(int(params.get("limit") or 120), 400))
            scoped_chain = []
            for entry in chain:
                ev = entry.get("event", {})
                topic = ev.get("event_type") or ev.get("topic") or ""
                if topic.startswith("browser."):
                    if not binding_id or ev.get("binding_id") != binding_id:
                        continue
                elif not include_device:
                    continue
                scoped_chain.append({
                    "seq": entry["seq"],
                    "hash": entry["hash"],
                    "prev_hash": entry.get("prev_hash"),
                    "timestamp": ev.get("timestamp"),
                    "topic": topic,
                    "severity": ev.get("severity"),
                    "source": ev.get("source"),
                    "event_id": ev.get("event_id"),
                    "data": {
                        "basename": Path(ev["file_path"]).name if ev.get("file_path") else None,
                        "domain": ev.get("hostname") if topic.startswith("browser.") else None,
                        "event_kind": ev.get("event_kind"),
                    },
                })
            return {"chain": scoped_chain}

        if op == "forensics.resolve_event_seq":
            ev_id = str(params.get("event_id") or "")
            found = self.store.lookup_event_for_scope(ev_id, binding_id, include_device)
            if not found:
                raise LookupError("Event not found or outside authorized scope.")
            seq = self.audit_logger.find_seq_by_event_id(ev_id)
            return {"event_id": ev_id, "seq": seq}

        if op == "forensics.get_proof":
            seq = int(params["seq"])
            proof = self.audit_logger.get_proof(seq)
            if not proof:
                raise LookupError("No sealed checkpoint covers this sequence yet.")
            # Verify caller is authorized for this sequence's record
            rec = self.audit_logger.get_entry_by_seq(seq)
            if rec:
                ev = rec.get("event", {})
                topic = ev.get("event_type") or ev.get("topic") or ""
                if topic.startswith("browser."):
                    if not binding_id or ev.get("binding_id") != binding_id:
                        raise PermissionError("Not authorized to inspect proof for another binding.")
                elif not include_device:
                    raise PermissionError("Device evidence authorization required.")
            return proof

        if op == "forensics.verify_proof":
            payload = params.get("proof") if isinstance(params.get("proof"), dict) else params
            return self.audit_logger.verify_proof_with_trust(payload)

        if op == "forensics.verify_chain":
            return self.audit_logger.verify_chain()

        if op == "forensics.verify_integrity":
            return self.audit_logger.verify_evidence_integrity()

        if op == "forensics.daily_seals":
            seals = self.audit_logger.get_daily_seals()
            return {"seals": seals, "daily_seals": seals}

        if op == "forensics.seal_day":
            date_str = str(params.get("date") or datetime.now(timezone.utc).strftime("%Y-%m-%d"))
            if not VALID_DATE_RE.match(date_str):
                raise ValueError("Invalid UTC date format; expected YYYY-MM-DD.")
            seal = self.audit_logger.seal_daily_evidence(date_str)
            return {"success": True, "seal": seal}

        if op == "forensics.verify_daily_seals":
            return self.audit_logger.verify_daily_seals()

        if op == "forensics.offhost_evidences":
            limit = min(int(params.get("limit") or 50), 200)
            chain = self.audit_logger.get_events(limit=limit)
            scoped_events = []
            for entry in chain:
                ev = entry.get("event", {})
                topic = ev.get("event_type") or ev.get("topic") or ""
                if topic.startswith("browser."):
                    if not binding_id or ev.get("binding_id") != binding_id:
                        continue
                elif not include_device:
                    continue
                redacted_ev = _strip_sensitive_event_fields(ev)
                if redacted_ev.get("file_path"):
                    redacted_ev["file_path"] = Path(str(redacted_ev["file_path"])).name
                scoped_events.append({
                    "seq": entry["seq"],
                    "hash": entry["hash"],
                    "event": redacted_ev,
                })
            cps = self.audit_logger.get_checkpoints() if hasattr(self.audit_logger, "get_checkpoints") else list(getattr(self.audit_logger, "_checkpoints", []))
            safe_cps = [
                {
                    "checkpoint_seq": c.get("checkpoint_seq"),
                    "events_included": c.get("events_included"),
                    "merkle_root": c.get("merkle_root"),
                    "signature": c.get("signature"),
                    "timestamp": c.get("timestamp"),
                }
                for c in cps
            ] if (include_device or binding_id) else []
            return {
                "total_checkpoints": len(safe_cps),
                "checkpoints": safe_cps,
                "events": scoped_events,
            }

        if op == "forensics.offhost_status":
            return {"config": self.off_host.get_config_sanitized(), "status": self.off_host.get_status()}

        if op == "forensics.offhost_test":
            self._require_admin(session)
            return await asyncio.to_thread(self.off_host.test_connection)

        if op == "incidents.list":
            if not binding_id and not include_device:
                raise PermissionError("Authorized scope required to view incidents.")
            out = []
            if include_device:
                out.extend(self.correlation_engine.get_incidents(device_id=self.device_id))
            anns = self.store.list_annotations(binding_id=binding_id, include_device=include_device)
            seen = {x.get("incident_id") for x in out}
            for a in anns:
                if a["incident_id"] not in seen:
                    out.append(a)
                else:
                    # Merge persisted SQLite notes/status cleanly after restart
                    for existing in out:
                        if existing.get("incident_id") == a["incident_id"]:
                            existing["status"] = a["status"]
                            if a["notes"]:
                                existing["notes"] = a["notes"]
                            if a["audit_history"]:
                                existing["audit_history"] = a["audit_history"]
            return {"incidents": out}

        if op == "incidents.update":
            inc_id = str(params.get("incident_id") or params.get("event_id") or "").strip()
            if not inc_id:
                raise ValueError("incident_id or event_id required.")

            # Determine authorization scope (correlated incident or stored event)
            corr = self.correlation_engine.get_incident(inc_id)
            if corr:
                self._require_device_scope(session)
                updated = self.correlation_engine.update_incident(
                    inc_id,
                    status=params.get("status"),
                    note_text=params.get("note_text"),
                    user=session["masked_label"],
                )
                self.store.upsert_annotation(
                    case_id=inc_id,
                    scope_type="device",
                    binding_id="",
                    status=params.get("status"),
                    note_text=params.get("note_text"),
                    author=session["masked_label"],
                )
                return {"incident": updated}

            # Allow annotating any authorized scoped event/rule alert by event_id
            ev_meta = self.store.get_event_scope(inc_id)
            if not ev_meta:
                if not include_device:
                    raise LookupError("Incident or alert not found in authorized scope.")
                ev_scope_type, ev_bid = "device", ""
            else:
                ev_scope_type = str(ev_meta["scope_type"])
                ev_bid = str(ev_meta.get("binding_id") or "")
                if ev_scope_type == "browser":
                    if not binding_id or ev_bid != binding_id:
                        raise PermissionError("Not authorized to annotate another binding's browser alert.")
                elif not include_device:
                    raise PermissionError("Device authorization required to annotate device alert.")

            saved = self.store.upsert_annotation(
                case_id=inc_id,
                scope_type=ev_scope_type,
                binding_id=ev_bid,
                status=params.get("status"),
                note_text=params.get("note_text"),
                author=session["masked_label"],
            )
            return {"incident": saved}

        if op == "reports.list":
            return {"reports": self.report_store.list_reports(scope_key=self._scope_key(binding_id, include_device))}

        if op == "reports.generate":
            date_str = str(params.get("date") or datetime.now(timezone.utc).strftime("%Y-%m-%d"))
            if not VALID_DATE_RE.match(date_str):
                raise ValueError("Invalid UTC report date; expected YYYY-MM-DD.")
            report = generate_report(
                self.audit_logger,
                date_str,
                binding_id=binding_id,
                include_device=include_device,
                store=self.store,
            )
            self.report_store.save(report, scope_key=self._scope_key(binding_id, include_device))
            return report

        if op == "reports.get":
            date_str = str(params.get("date") or "")
            if not VALID_DATE_RE.match(date_str):
                raise ValueError("Invalid UTC report date; expected YYYY-MM-DD.")
            rep = self.report_store.get(date_str, scope_key=self._scope_key(binding_id, include_device))
            if not rep:
                raise LookupError("Report not generated yet for this date.")
            return rep

        if op == "reports.export_bytes":
            date_str = str(params.get("date") or "")
            fmt = str(params.get("format") or "json").lower()
            if not VALID_DATE_RE.match(date_str):
                raise ValueError("Invalid UTC report date.")
            if fmt not in ("json", "csv", "pdf"):
                raise ValueError("Unsupported report format.")
            sk = self._scope_key(binding_id, include_device)
            rep = self.report_store.get(date_str, scope_key=sk)
            if not rep:
                rep = generate_report(
                    self.audit_logger,
                    date_str,
                    binding_id=binding_id,
                    include_device=include_device,
                    store=self.store,
                )
                self.report_store.save(rep, scope_key=sk)
            raw_bytes = to_pdf_bytes(rep) if fmt == "pdf" else to_csv_bytes(rep) if fmt == "csv" else to_json_bytes(rep)
            return {
                "filename": f"cryptoveil_report_{date_str}.{fmt}",
                "content_base64": base64.b64encode(raw_bytes).decode("ascii"),
                "bytes_length": len(raw_bytes),
            }

        if op == "reports.sync_checkup":
            date_str = str(params.get("date") or datetime.now(timezone.utc).strftime("%Y-%m-%d"))
            if not VALID_DATE_RE.match(date_str):
                raise ValueError("Invalid UTC report date; expected YYYY-MM-DD.")
            sk = self._scope_key(binding_id, include_device)
            rep = self.report_store.get(date_str, scope_key=sk)
            if not rep:
                rep = generate_report(
                    self.audit_logger,
                    date_str,
                    binding_id=binding_id,
                    include_device=include_device,
                    store=self.store,
                )
            return rep.get("synchronous_hash_checkup", {})

        if op == "rules.list":
            return {"rules": self.rule_manager.list_rules(category=params.get("category"))}

        if op == "rules.create":
            self._require_admin(session)
            rule = self.rule_manager.create_rule(params, creator="admin")
            self.mitre_engine.reload_rules()
            return {"rule": rule}

        if op == "rules.update":
            self._require_admin(session)
            rid = str(params.get("rule_id") or "")
            updates = {k: v for k, v in params.items() if k != "rule_id"}
            rule = self.rule_manager.update_rule(rid, updates, updater="admin")
            if not rule:
                raise LookupError("Rule not found.")
            self.mitre_engine.reload_rules()
            return {"rule": rule}

        if op == "rules.delete":
            self._require_admin(session)
            ok = self.rule_manager.delete_rule(str(params.get("rule_id") or ""), deleter="admin")
            self.mitre_engine.reload_rules()
            return {"deleted": ok}

        if op == "settings.get":
            return {
                "settings": {
                    "entropy_threshold": self.entropy_watcher._entropy_threshold,
                    "burst_count_threshold": self.entropy_watcher._burst_count_threshold,
                    "burst_window_seconds": self.entropy_watcher._burst_window,
                    "watch_paths": self.entropy_watcher._watch_paths,
                    "watch_exclusions": list(self.store.get_setting("watch_exclusions", [])),
                    "checkpoint_interval": int(self.store.get_setting("checkpoint_interval", 25)),
                },
                "offhost": self.off_host.get_config_sanitized(),
                "policies": self.policy_manager.get_policies(),
            }

        if op == "settings.update":
            self._require_admin(session)
            applied = {}
            partial_errors = []
            if "entropy_threshold" in params:
                val = float(params["entropy_threshold"])
                if not (1.0 <= val <= 8.0):
                    raise ValueError("entropy_threshold must be between 1.0 and 8.0.")
                self.store.set_setting("entropy_threshold", val, session["masked_label"])
                self.entropy_watcher.update_thresholds(entropy_threshold=val)
                applied["entropy_threshold"] = val
            if "burst_count_threshold" in params:
                bval = int(params["burst_count_threshold"])
                if not (2 <= bval <= 500):
                    raise ValueError("burst_count_threshold must be between 2 and 500.")
                self.store.set_setting("burst_count_threshold", bval, session["masked_label"])
                self.entropy_watcher.update_thresholds(burst_count_threshold=bval)
                applied["burst_count_threshold"] = bval
            if "watch_exclusions" in params:
                if not isinstance(params["watch_exclusions"], list):
                    raise ValueError("watch_exclusions must be a list.")
                excl = [str(x).strip() for x in params["watch_exclusions"] if str(x).strip()]
                self.store.set_setting("watch_exclusions", excl, session["masked_label"])
                self.entropy_watcher.update_exclusions(excl)
                applied["watch_exclusions"] = excl
            if "watch_paths" in params:
                if not isinstance(params["watch_paths"], list):
                    raise ValueError("watch_paths must be a list.")
                valid_paths = []
                for wp in params["watch_paths"]:
                    p = Path(str(wp))
                    if p.exists() and p.is_dir():
                        valid_paths.append(str(p.resolve()))
                    else:
                        partial_errors.append(f"Directory does not exist: {wp}")
                if not valid_paths:
                    raise ValueError("No valid existing directories supplied in watch_paths.")
                self.store.set_setting("watch_paths", valid_paths, session["masked_label"])
                self.entropy_watcher.update_watch_paths(valid_paths)
                applied["watch_paths"] = valid_paths
            if "offhost" in params and isinstance(params["offhost"], dict):
                self.off_host.save_config(params["offhost"])
                applied["offhost"] = self.off_host.get_config_sanitized()
            return {
                "saved": True,
                "applied_live": applied,
                "partial_errors": partial_errors,
                "effective": {
                    "entropy_threshold": self.entropy_watcher._entropy_threshold,
                    "burst_count_threshold": self.entropy_watcher._burst_count_threshold,
                    "watch_paths": self.entropy_watcher._watch_paths,
                    "watch_exclusions": list(self.entropy_watcher._exclusions),
                },
            }

        if op == "browser.installed":
            return {
                "browsers": BrowserProfileScanner.get_installed_browsers(),
                "extension_path": str(self.paths.extension_dir),
                "host_installed": self.paths.browser_host_exe.exists(),
                "store_distribution": "pending (use Load Unpacked developer install with bundled extension folder)",
            }

        if op == "policies.get":
            return self.policy_manager.get_policies()

        if op == "policies.classify_domain":
            return self.policy_manager.classify_domain(
                str(params.get("domain") or ""),
                bool(params.get("is_https", True)),
            )

        raise ValueError(f"Unsupported or disallowed operation: {op}")

    @staticmethod
    def _scope_key(binding_id: Optional[str], include_device: bool) -> str:
        b = binding_id or "unbound"
        d = "dev1" if include_device else "dev0"
        return f"{b}__{d}"

    @staticmethod
    def _severity_for_browser_event(kind: str, raw: dict[str, Any]) -> EventSeverity:
        explicit = str(raw.get("severity") or "").lower()
        if explicit in ("info", "low", "medium", "high", "critical"):
            return EventSeverity(explicit)
        if kind == "site_warning":
            return EventSeverity.HIGH
        if kind in ("shadow_ai_network", "shadow_ai_iframe", "cookie_audit"):
            return EventSeverity.MEDIUM if raw.get("needs_review_count") else EventSeverity.LOW
        return EventSeverity.INFO
