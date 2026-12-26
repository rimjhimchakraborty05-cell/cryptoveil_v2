"""
main.py — FastAPI application entry point + lifespan wiring.

Boots the event bus, every sensor, both analysis engines, the forensic audit
logger + off-host store, and the daily report scheduler; wires them all
together through the EventBroker; and exposes the REST API plus two
WebSocket broadcast channels (dashboard, browser extension). Started via
run.py at the project root:

    python run.py
"""
from __future__ import annotations

import asyncio
import logging
import os
import sys
import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import RedirectResponse
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from ..bus.event_bus import EventBroker
from ..engines.correlation_engine import CorrelationEngine
from ..engines.mitre_engine import MitreEngine
from ..engines.network_engine import NetworkEngine
from ..engines.rule_manager import RuleManager
from ..forensics.audit_logger import AuditLogger
from ..forensics.off_host_store import OffHostStore
from ..reports.scheduler import ReportScheduler
from ..reports.store import ReportStore
from ..sensors.clipboard_watcher import ClipboardWatcher
from ..sensors.entropy_watcher import EntropyWatcher
from ..sensors.process_watcher import ProcessWatcher
from .auth import BridgeAuthManager
from .device_registry import DeviceRegistry
from .policies import PolicyManager
from .rbac import RBACManager
from . import routes
from .ws_manager import WebSocketManager

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("cryptoveil.server")

def _resolve_base_dir() -> Path:
    if getattr(sys, "frozen", False):
        meipass = getattr(sys, "_MEIPASS", None)
        if meipass and Path(meipass).exists():
            return Path(meipass)
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parents[2]


BASE_DIR = _resolve_base_dir()


def _get_persistent_base_dir() -> Path:
    if getattr(sys, "frozen", False) or os.environ.get("CRYPTOVEIL_USE_APPDATA", "").lower() in ("1", "true"):
        local_app = os.environ.get("LOCALAPPDATA")
        if local_app:
            p = Path(local_app) / "CryptoVeil"
            p.mkdir(parents=True, exist_ok=True)
            return p
    return BASE_DIR


def _resolve_data_dir() -> Path:
    return _get_persistent_base_dir() / "data"


def _resolve_offhost_dir() -> Path:
    return _get_persistent_base_dir() / "offhost_evidence"


def _resolve_rules_path() -> Path:
    p = BASE_DIR / "process_rules.json"
    if p.exists():
        return p
    if getattr(sys, "frozen", False):
        p2 = Path(sys.executable).resolve().parent / "process_rules.json"
        if p2.exists():
            return p2
    return p


def _resolve_dashboard_dir() -> Path:
    d = BASE_DIR / "dashboard"
    if d.exists():
        return d
    if getattr(sys, "frozen", False):
        d2 = Path(sys.executable).resolve().parent / "dashboard"
        if d2.exists():
            return d2
        d3 = Path(sys.executable).resolve().parent / "_internal" / "dashboard"
        if d3.exists():
            return d3
    return d


DATA_DIR = Path(os.environ.get("CRYPTOVEIL_DATA_DIR", _resolve_data_dir()))
OFFHOST_DIR = Path(os.environ.get("CRYPTOVEIL_OFFHOST_DIR", _resolve_offhost_dir()))
RULES_PATH = Path(os.environ.get("CRYPTOVEIL_RULES_PATH", _resolve_rules_path()))


def _resolve_watch_paths() -> list[str]:
    env_paths = os.environ.get("CRYPTOVEIL_WATCH_PATHS")
    if env_paths:
        return [p for p in env_paths.split(os.pathsep) if p]
    paths: list[str] = []
    w = DATA_DIR / "watch"
    w.mkdir(parents=True, exist_ok=True)
    paths.append(str(w))

    # Monitor active user workspace folders for real-time filesystem telemetry
    home = Path.home()
    for folder_name in ("Desktop", "Documents"):
        candidate = home / folder_name
        try:
            if candidate.exists() and candidate.is_dir() and os.access(candidate, os.R_OK):
                paths.append(str(candidate))
        except Exception:
            pass
    return paths

WATCH_PATHS = _resolve_watch_paths()
DASHBOARD_DIR = _resolve_dashboard_dir()


@asynccontextmanager
async def lifespan(app: FastAPI):
    broker = EventBroker()
    broker.set_loop(asyncio.get_running_loop())

    off_host = OffHostStore(OFFHOST_DIR)
    audit_logger = AuditLogger(broker, DATA_DIR, off_host)
    audit_logger.attach()

    rule_manager = RuleManager(DATA_DIR, RULES_PATH)
    mitre_engine = MitreEngine(broker, RULES_PATH, rule_manager)
    mitre_engine.attach()
    network_engine = NetworkEngine(broker)

    process_watcher = ProcessWatcher(broker)
    entropy_watcher = EntropyWatcher(broker, WATCH_PATHS)
    clipboard_watcher = ClipboardWatcher(broker)

    report_store = ReportStore(DATA_DIR / "reports")
    scheduler = ReportScheduler(audit_logger, report_store)

    ws_manager = WebSocketManager()
    broker.subscribe("*", ws_manager.broadcast_event)

    auth_manager = BridgeAuthManager(DATA_DIR)
    device_registry = DeviceRegistry(DATA_DIR)
    correlation_engine = CorrelationEngine(broker, DATA_DIR)
    correlation_engine.attach()
    rbac_manager = RBACManager(DATA_DIR)
    policy_manager = PolicyManager(DATA_DIR)

    app.state.broker = broker
    app.state.audit_logger = audit_logger
    app.state.off_host = off_host
    app.state.rule_manager = rule_manager
    app.state.mitre_engine = mitre_engine
    app.state.network_engine = network_engine
    app.state.process_watcher = process_watcher
    app.state.entropy_watcher = entropy_watcher
    app.state.clipboard_watcher = clipboard_watcher
    app.state.report_store = report_store
    app.state.scheduler = scheduler
    app.state.ws_manager = ws_manager
    app.state.auth_manager = auth_manager
    app.state.device_registry = device_registry
    app.state.correlation_engine = correlation_engine
    app.state.rbac_manager = rbac_manager
    app.state.policy_manager = policy_manager
    app.state.start_time = time.time()

    process_watcher.start()
    network_engine.start()
    entropy_watcher.start()
    clipboard_watcher.start()
    scheduler.start()

    log.info("CryptoVeil agent fully wired and running")
    try:
        yield
    finally:
        log.info("CryptoVeil agent shutting down...")
        try:
            await process_watcher.stop()
        except Exception as e:
            log.warning("Error stopping process watcher: %s", e)
        try:
            await network_engine.stop()
        except Exception as e:
            log.warning("Error stopping network engine: %s", e)
        try:
            entropy_watcher.stop()
        except Exception as e:
            log.warning("Error stopping entropy watcher: %s", e)
        try:
            await clipboard_watcher.stop()
        except Exception as e:
            log.warning("Error stopping clipboard watcher: %s", e)
        try:
            await scheduler.stop()
        except Exception as e:
            log.warning("Error stopping scheduler: %s", e)
        try:
            await broker.shutdown()
        except Exception as e:
            log.warning("Error draining event broker: %s", e)
        log.info("CryptoVeil agent shut down cleanly")


app = FastAPI(title="CryptoVeil Agent", version="2.0.0", lifespan=lifespan)

# Restrict CORS to local web dashboards and Chrome/Edge browser extensions
CORS_ORIGIN_REGEX = r"^(http://(127\.0\.0\.1|localhost)(:\d+)?|chrome-extension://.*|moz-extension://.*)$"

app.add_middleware(
    CORSMiddleware,
    allow_origin_regex=CORS_ORIGIN_REGEX,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)

app.include_router(routes.router)

if DASHBOARD_DIR.exists():
    app.mount("/dashboard", StaticFiles(directory=str(DASHBOARD_DIR), html=True), name="dashboard")

    @app.get("/")
    async def index_root(tab: Optional[str] = None):
        target = "/dashboard/" + (f"?tab={tab}" if tab else "")
        return RedirectResponse(url=target, status_code=307)


@app.websocket("/ws/dashboard")
async def ws_dashboard(websocket: WebSocket):
    await app.state.ws_manager.connect("dashboard", websocket)
    try:
        while True:
            await websocket.receive_text()  # dashboard is push-only; drain any pings
    except WebSocketDisconnect:
        app.state.ws_manager.disconnect("dashboard", websocket)


@app.websocket("/ws/extension")
async def ws_extension(websocket: WebSocket):
    token = websocket.query_params.get("token")
    auth_mgr: Optional[BridgeAuthManager] = getattr(app.state, "auth_manager", None)
    is_authenticated = False

    if auth_mgr and token and auth_mgr.validate_token(token):
        is_authenticated = True

    await app.state.ws_manager.connect("extension", websocket)
    try:
        # If immediately authenticated via query parameter, send acknowledgement
        if is_authenticated:
            await websocket.send_text(json.dumps({"type": "auth_success", "authenticated": True}))

        while True:
            raw_msg = await websocket.receive_text()
            try:
                parsed = json.loads(raw_msg)
            except Exception:
                continue

            msg_type = parsed.get("type", "")

            # Support in-band pairing or authentication handshake
            if msg_type in ("extension_hello", "extension_account_sync", "extension_auth"):
                candidate_token = parsed.get("token") or token
                if auth_mgr and auth_mgr.validate_token(candidate_token):
                    is_authenticated = True
                    client_id = parsed.get("client_id") or parsed.get("user_email") or f"ext_{id(websocket)}"
                    account_id = parsed.get("account_id") or parsed.get("user_email") or client_id
                    auth_mgr.register_client(
                        client_id,
                        {
                            "client_id": client_id,
                            "account_id": account_id,
                            "browser": parsed.get("browser_name", "Google Chrome (MV3)"),
                            "profile": parsed.get("profile_dir", "Default"),
                            "user_email": parsed.get("user_email", ""),
                        }
                    )
                    await websocket.send_text(json.dumps({"type": "auth_success", "authenticated": True}))
                else:
                    await websocket.send_text(json.dumps({
                        "type": "auth_error",
                        "authenticated": False,
                        "message": "Invalid bridge token. Pair extension using settings in CryptoVeil.",
                    }))
                    continue

            # If not yet authenticated, reject telemetry
            if not is_authenticated and auth_mgr:
                await websocket.send_text(json.dumps({
                    "type": "auth_required",
                    "authenticated": False,
                    "message": "Authentication required. Please pair extension with local agent.",
                }))
                continue

            await routes.handle_extension_ws_message(app, raw_msg)
    except WebSocketDisconnect:
        app.state.ws_manager.disconnect("extension", websocket)
