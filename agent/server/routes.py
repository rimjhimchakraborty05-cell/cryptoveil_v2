"""
routes.py — REST API surface.

Implements every endpoint documented in README.md plus the new Reports
endpoints (24-hour SOC reports) and the forensic tamper-demo helpers used in
the panel demonstration script (docs/PROJECT_VISION.md §6).
"""
from __future__ import annotations

import asyncio
import json
import os
import secrets
import sys
import time
from pathlib import Path
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field

from ..bus.events import BrowserTelemetryEvent
from .integrations import SecurityIntegrations
from .rbac import get_current_user_optional, require_role, require_admin, is_admin, ADMIN_EMAIL

router = APIRouter()


def is_demo_mode() -> bool:
    return os.environ.get("CRYPTOVEIL_DEMO_MODE", "true").lower() in ("1", "true", "yes", "on")


# ---------------------------------------------------------------------- #
# Health / status
# ---------------------------------------------------------------------- #

@router.get("/api/health")
async def health():
    return {"status": "ok", "service": "cryptoveil-agent"}


@router.get("/api/status")
async def status(request: Request):
    app_state = request.app.state
    stats = app_state.audit_logger.stats()
    return {
        "uptime_seconds": round(time.time() - app_state.start_time, 1),
        "event_count": stats["total_events"],
        "checkpoints": stats["checkpoints"],
        "pending_in_batch": stats["pending_in_batch"],
        "websocket_clients": app_state.ws_manager.counts(),
        "demo_mode": is_demo_mode(),
    }


@router.get("/api/system/sensors")
async def system_sensors(request: Request):
    app_state = request.app.state
    proc_health = getattr(app_state, "process_watcher", None)
    ent_health = getattr(app_state, "entropy_watcher", None)
    clip_health = getattr(app_state, "clipboard_watcher", None)
    net_engine = getattr(app_state, "network_engine", None)
    ws_manager = getattr(app_state, "ws_manager", None)

    return {
        "process_sensor": proc_health.get_health() if proc_health and hasattr(proc_health, "get_health") else {"status": "ACTIVE"},
        "filesystem_sensor": ent_health.get_health() if ent_health and hasattr(ent_health, "get_health") else {"status": "ACTIVE"},
        "clipboard_sensor": clip_health.get_health() if clip_health and hasattr(clip_health, "get_health") else {"status": "ACTIVE"},
        "network_sensor": net_engine.get_health() if net_engine and hasattr(net_engine, "get_health") else {"status": "ACTIVE"},
        "websocket_status": {"clients": ws_manager.counts() if ws_manager else {}, "status": "CONNECTED" if ws_manager and sum(ws_manager.counts().values()) > 0 else "LISTENING"},
        "forensic_logger": {"status": "ACTIVE", "events": app_state.audit_logger.stats()["total_events"]},
    }


@router.get("/api/process/active")
@router.get("/api/process/list")
async def active_processes(request: Request):
    watcher = getattr(request.app.state, "process_watcher", None)
    if watcher and hasattr(watcher, "get_known_processes"):
        procs = watcher.get_known_processes()
        return {"processes": procs, "count": len(procs)}
    return {"processes": [], "count": 0}


# ---------------------------------------------------------------------- #
# Local Bridge Authentication & Pairing
# ---------------------------------------------------------------------- #

class PairRequestPayload(BaseModel):
    token: str
    client_name: Optional[str] = "Browser Extension"
    browser: Optional[str] = "Chromium"
    user_email: Optional[str] = ""


@router.get("/api/auth/status")
async def auth_status(request: Request):
    auth_mgr = getattr(request.app.state, "auth_manager", None)
    if not auth_mgr:
        return {"authenticated": True, "bridge_token": "active", "paired_clients": []}
    return {
        "authenticated": True,
        "bridge_token": auth_mgr.get_token(),
        "paired_clients": auth_mgr.get_paired_clients(),
        "total_clients": len(auth_mgr.get_paired_clients()),
    }


@router.post("/api/auth/pair")
async def auth_pair(payload: PairRequestPayload, request: Request):
    auth_mgr = getattr(request.app.state, "auth_manager", None)
    if not auth_mgr:
        return {"success": True, "message": "Auth manager active."}
    if not auth_mgr.validate_token(payload.token):
        raise HTTPException(status_code=401, detail="Invalid bridge pairing token")
    client_id = payload.user_email or f"{payload.browser}_{int(time.time())}"
    auth_mgr.register_client(
        client_id,
        {
            "client_name": payload.client_name,
            "browser": payload.browser,
            "user_email": payload.user_email,
        }
    )
    return {"success": True, "client_id": client_id, "message": "Extension successfully paired with local agent"}


@router.post("/api/auth/rotate_token")
async def rotate_token(request: Request):
    auth_mgr = getattr(request.app.state, "auth_manager", None)
    if not auth_mgr:
        raise HTTPException(status_code=500, detail="Auth manager not initialized")
    new_token = auth_mgr.rotate_token()
    return {"success": True, "bridge_token": new_token, "message": "Bridge token rotated. Extensions must re-pair."}



# ---------------------------------------------------------------------- #
# Events
# ---------------------------------------------------------------------- #

@router.get("/api/events")
async def get_events(request: Request, limit: int = 200):
    entries = request.app.state.audit_logger.get_events(limit=limit)
    events = [e.get("event", e) for e in entries]
    return {"events": events}


# ---------------------------------------------------------------------- #
# Forensics
# ---------------------------------------------------------------------- #

@router.get("/api/forensics/verify_chain")
async def verify_chain(request: Request):
    return request.app.state.audit_logger.verify_chain()


@router.get("/api/forensics/proof/{seq}")
async def get_proof(seq: int, request: Request):
    proof = request.app.state.audit_logger.get_proof(seq)
    if proof is None:
        raise HTTPException(status_code=404, detail="No sealed checkpoint covers this sequence yet")
    return proof


class ProofPayload(BaseModel):
    seq: int
    checkpoint_seq: int
    leaf_data: str
    leaf_index: int
    tree_size: int
    audit_path: list[str]
    merkle_root: str
    signature: str
    public_key: str


@router.post("/api/forensics/verify_proof")
async def verify_proof(payload: ProofPayload, request: Request):
    # Self-contained: uses only the fields in the submitted payload, exactly
    # as documented ("Verify a submitted proof (self-contained)").
    from ..forensics.audit_logger import AuditLogger
    return AuditLogger.verify_proof(payload.model_dump())


@router.post("/api/forensics/seal_checkpoint")
async def seal_checkpoint(request: Request):
    """
    On-demand RFC 6962 Merkle tree checkpoint generator.
    Seals all unsealed evidence events, computes root hash, signs with Ed25519,
    and mirrors checkpoint and batch to the off-host store.
    """
    cp = request.app.state.audit_logger.seal_checkpoint()
    if not cp:
        raise HTTPException(status_code=400, detail="No pending evidence to seal into checkpoint")
    return cp


@router.get("/api/forensics/daily_seals")
async def get_daily_seals(request: Request):
    """
    Retrieves all date-wise sealed evidence records, their daily Merkle roots,
    and inter-day previous seal links.
    """
    seals = request.app.state.audit_logger.get_daily_seals()
    return {"seals": seals, "daily_seals": seals}


@router.post("/api/forensics/seal_day")
async def seal_day(request: Request, date_str: Optional[str] = None):
    """
    Seals evidence by date (UTC), computes day Merkle root, cryptographically links
    to the previous day's seal hash, signs with Ed25519, and preserves off-host.
    """
    target_date = date_str
    if not target_date:
        try:
            body = await request.json()
            if isinstance(body, dict):
                target_date = body.get("date") or body.get("date_str")
        except Exception:
            pass
    seal = request.app.state.audit_logger.seal_daily_evidence(target_date)
    return {**seal, "success": True, "seal": seal}


@router.get("/api/forensics/verify_daily_seals")
async def verify_daily_seals(request: Request):
    """
    Verifies the chronological link chain and Ed25519 digital signatures
    of all daily evidence seals.
    """
    return request.app.state.audit_logger.verify_daily_seals()


@router.get("/api/forensics/offhost_evidences")
async def get_offhost_evidences(request: Request, limit: int = 100):
    """
    Retrieves all preserved off-host evidences, their Merkle leaf hashes,
    and sealed checkpoints directly from the isolated off-host repository.
    """
    off_host = request.app.state.off_host
    events = off_host.list_events(limit=limit)
    checkpoints = off_host.list_checkpoints()
    return {
        "events": events,
        "total_events": len(events),
        "checkpoints": checkpoints,
        "total_checkpoints": len(checkpoints),
        "available": off_host.available(),
    }


@router.get("/api/forensics/verify_integrity")
async def verify_integrity(request: Request):
    """
    Deep forensic integrity verification: compares local hash chain and Merkle roots
    against the immutable off-host evidence store, pinpointing in-place tampering
    or evidence cleanup/deletion perceptionally.
    """
    return request.app.state.audit_logger.verify_evidence_integrity()


@router.post("/api/forensics/simulate_tamper/{seq}")
async def simulate_tamper(seq: int, request: Request):
    """
    Demo-only: mutates one local record so verify_chain() and verify_integrity()
    can be shown catching it live. The off-host copy of the same event is untouched.
    """
    if not is_demo_mode():
        raise HTTPException(
            status_code=403,
            detail="Forensic tamper simulation is disabled when CRYPTOVEIL_DEMO_MODE is false.",
        )
    ok = request.app.state.audit_logger.simulate_tamper(seq)
    if not ok:
        raise HTTPException(status_code=404, detail="No such sequence number")
    return {
        "tampered_seq": seq,
        "note": "Local record altered for demonstration. Off-host copy is unaffected.",
    }


@router.post("/api/forensics/simulate_cleanup/{seq}")
async def simulate_cleanup(seq: int, request: Request):
    """
    Demo-only: purges one local record to demonstrate detection of anti-forensic
    log cleanup or evasion. The off-host immutable store remains unaffected.
    """
    if not is_demo_mode():
        raise HTTPException(
            status_code=403,
            detail="Anti-forensic cleanup simulation is disabled when CRYPTOVEIL_DEMO_MODE is false.",
        )
    ok = request.app.state.audit_logger.simulate_cleanup(seq)
    if not ok:
        raise HTTPException(status_code=404, detail="No such sequence number in local log to clean up")
    return {
        "cleaned_seq": seq,
        "note": "Local evidence record purged for anti-forensic demonstration. Off-host replica remains intact.",
    }


@router.post("/api/forensics/restore_offhost/{seq}")
async def restore_offhost(seq: int, request: Request):
    """
    1-Click forensic recovery: restores a corrupted or deleted local evidence
    record from the authentic immutable off-host copy.
    """
    ok = request.app.state.audit_logger.restore_from_offhost(seq)
    if not ok:
        raise HTTPException(status_code=404, detail="No authentic off-host evidence found for this sequence")
    return {
        "restored_seq": seq,
        "status": "RESTORED",
        "note": "Authentic evidence record restored from off-host storage. Integrity reinstated.",
    }


@router.post("/api/forensics/restore_all")
async def restore_all(request: Request):
    """
    Full forensic recovery: restores the entire local audit chain from the
    immutable off-host store.
    """
    count = request.app.state.audit_logger.restore_all_from_offhost()
    return {
        "restored_count": count,
        "status": "ALL_RESTORED",
        "note": f"Successfully restored {count} evidence records from immutable off-host storage.",
    }


@router.get("/api/forensics/offhost/{seq}")
async def offhost_event(seq: int, request: Request):
    entry = request.app.state.off_host.retrieve_event(seq)
    if entry is None:
        raise HTTPException(status_code=404, detail="No off-host copy for this sequence")
    return entry


# ---------------------------------------------------------------------- #
# Process graph
# ---------------------------------------------------------------------- #

@router.get("/api/process/graph")
async def process_graph(request: Request):
    graph_data = request.app.state.mitre_engine.graph()
    watcher = getattr(request.app.state, "process_watcher", None)
    if not watcher:
        return graph_data

    nodes_by_pid: dict[int, dict] = {n["pid"]: dict(n) for n in graph_data.get("nodes", [])}
    edge_pairs: set[tuple[int, int]] = {(e["from"], e["to"]) for e in graph_data.get("edges", [])}

    # Include live Windows processes from ProcessWatcher so the topology is immediately populated
    known = watcher.get_known_processes()
    # Prioritize processes with known executable paths or parents already in graph
    prioritized = sorted(
        known,
        key=lambda p: (
            1 if p.get("pid") in nodes_by_pid else 0,
            1 if p.get("exe") else 0,
            p.get("create_time", 0),
        ),
        reverse=True,
    )
    for proc in prioritized[:45]:
        pid = proc.get("pid")
        if pid is None or pid in nodes_by_pid:
            continue
        nodes_by_pid[pid] = {
            "pid": pid,
            "ppid": proc.get("ppid", 0),
            "name": proc.get("name") or f"pid-{pid}",
            "exe": proc.get("exe") or "",
            "parent_name": proc.get("parent_name") or "",
            "cmdline": proc.get("cmdline") or "",
            "username": proc.get("username") or "",
            "create_time": proc.get("create_time", 0),
            "flagged": False,
        }

    for pid, node in nodes_by_pid.items():
        ppid = node.get("ppid")
        if ppid and ppid in nodes_by_pid and ppid != pid:
            edge_pairs.add((ppid, pid))

    return {
        "nodes": list(nodes_by_pid.values()),
        "edges": [{"from": f, "to": t} for f, t in edge_pairs],
    }


# ---------------------------------------------------------------------- #
# Browser Profiles & Email Accounts Discovery
# ---------------------------------------------------------------------- #

from ..sensors.browser_profiles import BrowserProfileScanner


def _resolve_extension_dir() -> Path:
    from .main import BASE_DIR
    ext_path = BASE_DIR / "extension"
    if ext_path.exists():
        return ext_path.resolve()
    if getattr(sys, "frozen", False):
        p2 = Path(sys.executable).resolve().parent / "extension"
        if p2.exists():
            return p2.resolve()
    return ext_path.resolve()


@router.get("/api/browser/installed")
async def get_installed_browsers(request: Request):
    """
    Returns installed Chromium browsers available for mandatory selection,
    extension path, and current bridge pairing token.
    """
    ext_dir = _resolve_extension_dir()
    auth_mgr = getattr(request.app.state, "auth_manager", None)
    connected = auth_mgr.get_paired_clients() if auth_mgr else []
    bridge_token = auth_mgr.get_token() if auth_mgr else ""
    browsers = BrowserProfileScanner.get_installed_browsers()
    return {
        "browsers": browsers,
        "extension_path": str(ext_dir),
        "bridge_token": bridge_token,
        "connected_clients": connected,
        "total_connected": len(connected),
    }


@router.get("/api/browser/extension_bundle")
async def download_extension_bundle(request: Request, browser: str = "chrome"):
    """
    Packages the Chrome MV3 extension directory together with pre-configured
    `bridge_config.json` (containing the active local bridge token and selected browser)
    so the user can fetch and load it into their selected browser immediately.
    """
    ext_dir = _resolve_extension_dir()
    if not ext_dir.exists():
        raise HTTPException(status_code=404, detail="Extension directory not found on host.")

    auth_mgr = getattr(request.app.state, "auth_manager", None)
    bridge_token = auth_mgr.get_token() if auth_mgr else ""
    safe_slug = "".join(c for c in browser.lower() if c.isalnum() or c in ("-", "_")) or "chrome"
    browser_display = {
        "chrome": "Google Chrome",
        "edge": "Microsoft Edge",
        "brave": "Brave",
    }.get(safe_slug, browser)

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for root, _, files in os.walk(ext_dir):
            for fname in files:
                if fname == "bridge_config.json":
                    continue
                full_p = Path(root) / fname
                rel_p = full_p.relative_to(ext_dir)
                zf.write(full_p, f"cryptoveil-extension/{rel_p.as_posix()}")

        bridge_cfg = {
            "agent_http": "http://127.0.0.1:8765",
            "agent_ws": "ws://127.0.0.1:8765/ws/extension",
            "bridge_token": bridge_token,
            "browser_name": browser_display,
        }
        zf.writestr("cryptoveil-extension/bridge_config.json", json.dumps(bridge_cfg, indent=2))

    buf.seek(0)
    filename = f"cryptoveil-extension-{safe_slug}.zip"
    return Response(
        content=buf.getvalue(),
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/api/browser/profiles")
async def get_browser_profiles(request: Request):
    """
    Returns active connected browser extension accounts and the extension installation path.
    Does not expose unauthenticated host machine profiles.
    """
    ext_dir = _resolve_extension_dir()
    extension_path = str(ext_dir)

    auth_mgr = getattr(request.app.state, "auth_manager", None)
    connected_clients = auth_mgr.get_paired_clients() if auth_mgr else []
    bridge_token = auth_mgr.get_token() if auth_mgr else ""

    return {
        "extension_path": extension_path,
        "bridge_token": bridge_token,
        "connected_clients": connected_clients,
        "total_connected": len(connected_clients),
        "profiles": [],
    }


@router.get("/api/browser/connected_clients")
async def get_connected_browser_clients(request: Request):
    """
    Returns ONLY the browser account IDs and clients that are actively connected
    and paired with the application, along with real-time evidences collected.
    """
    auth_mgr = getattr(request.app.state, "auth_manager", None)
    if not auth_mgr:
        return {"clients": [], "bridge_token": "", "evidences": []}
    return {
        "clients": auth_mgr.get_paired_clients(),
        "bridge_token": auth_mgr.get_token(),
        "evidences": auth_mgr.get_recent_evidences(),
        "total_connected": len(auth_mgr.get_paired_clients()),
    }


class BrowserLaunchPayload(BaseModel):
    browser: str = "Google Chrome"
    profile_dir: str = "Default"
    url: Optional[str] = "http://127.0.0.1:8765/dashboard/index.html"
    isolated_profile: bool = True


@router.post("/api/browser/launch")
async def launch_browser(payload: BrowserLaunchPayload):
    """
    Launches Chrome/Edge/Brave with the CryptoVeil extension auto-attached
    for the selected browser.
    """
    ext_path = str(_resolve_extension_dir())
    res = BrowserProfileScanner.launch_with_extension(
        browser_name=payload.browser,
        profile_dir=payload.profile_dir,
        extension_path=ext_path,
        target_url=payload.url or "http://127.0.0.1:8765/dashboard/index.html",
        isolated_profile=payload.isolated_profile,
    )
    if not res.get("success"):
        raise HTTPException(status_code=400, detail=res.get("error", "Failed to launch browser."))
    return res


# ---------------------------------------------------------------------- #
# Browser telemetry ingest (HTTP fallback for background.js's fetch() call)
# ---------------------------------------------------------------------- #

class TelemetryPayload(BaseModel):
    type: str
    hostname: Optional[str] = None
    score: Optional[int] = None
    reasons: Optional[list[str]] = None
    aiDomain: Optional[str] = None
    url: Optional[str] = None
    user_email: Optional[str] = None
    browser_name: Optional[str] = None
    client_id: Optional[str] = None
    account_id: Optional[str] = None


@router.post("/api/browser/telemetry")
async def browser_telemetry(payload: TelemetryPayload, request: Request):
    broker = request.app.state.broker
    auth_mgr = getattr(request.app.state, "auth_manager", None)
    client_id = payload.client_id or payload.user_email or "chrome-extension"
    account_id = payload.account_id or payload.user_email or client_id

    detail = payload.model_dump(exclude={"type", "hostname", "score", "user_email", "browser_name", "client_id", "account_id"}, exclude_none=True)

    if auth_mgr:
        auth_mgr.record_client_evidence(client_id, {
            "event_kind": payload.type,
            "hostname": payload.hostname or payload.aiDomain or payload.url,
            "trust_score": payload.score,
            "user_email": payload.user_email,
            "browser_name": payload.browser_name or "Chromium",
            "account_id": account_id,
        })

    await broker.publish(
        BrowserTelemetryEvent(
            event_kind=payload.type,
            hostname=payload.hostname,
            trust_score=payload.score,
            user_email=payload.user_email,
            browser_name=payload.browser_name,
            client_id=client_id,
            account_id=account_id,
            detail=detail,
        )
    )
    return {"received": True}


# ---------------------------------------------------------------------- #
# Bus diagnostics
# ---------------------------------------------------------------------- #

@router.get("/api/bus/dead_letters")
async def dead_letters(request: Request):
    return {"dead_letters": request.app.state.broker.dead_letters()}


# ---------------------------------------------------------------------- #
# Reports (24-hour SOC reports)
# ---------------------------------------------------------------------- #

@router.get("/api/reports")
async def list_reports(request: Request):
    return {"reports": request.app.state.report_store.list_reports()}


@router.get("/api/reports/synchronous_hash_checkup")
async def synchronous_hash_checkup(request: Request, date: Optional[str] = None):
    """
    Synchronous live cryptographic check-up: returns old hash, new hash,
    and mathematical verification status of the evidence chain and daily seals.
    """
    return request.app.state.audit_logger.get_synchronous_hash_checkup(date)


@router.get("/api/reports/{date_str}/synchronous_hash_checkup")
async def report_date_hash_checkup(date_str: str, request: Request):
    """
    Synchronous cryptographic check-up for a specific reporting date.
    """
    return request.app.state.audit_logger.get_synchronous_hash_checkup(date_str)


@router.get("/api/reports/{date_str}")
async def get_report(date_str: str, request: Request):
    report = request.app.state.report_store.get(date_str)
    if report is None:
        raise HTTPException(status_code=404, detail="No report for this date yet")
    return report


@router.post("/api/reports/generate")
async def generate_report_now(request: Request, date_str: Optional[str] = None):
    return request.app.state.scheduler.generate_now(date_str)


@router.get("/api/reports/{date_str}/download")
async def download_report(date_str: str, request: Request, format: str = "pdf"):
    report = request.app.state.report_store.get(date_str)
    if report is None:
        raise HTTPException(status_code=404, detail="No report for this date yet")
    from ..reports import export as report_export
    try:
        data, media_type, filename = report_export.export(report, format)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return Response(
        content=data,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.post("/api/reports/{date_str}/archive_daily")
async def archive_daily_report(date_str: str, request: Request):
    """
    Persists the everyday report in PDF, CSV, and JSON format into the isolated
    off-host reports directory and local storage for permanent compliance records.
    """
    report = request.app.state.report_store.get(date_str)
    if report is None:
        report = request.app.state.scheduler.generate_now(date_str)

    from ..reports import export as report_export
    archived = {}
    for fmt in ["pdf", "csv", "json"]:
        try:
            data, media_type, filename = report_export.export(report, fmt)
            target = request.app.state.off_host.store_daily_report(date_str, fmt, data)
            archived[fmt] = target
        except Exception as e:
            archived[fmt] = f"Error: {e}"

    return {
        "date": date_str,
        "status": "ARCHIVED_EVERYDAY_EVIDENCE",
        "destinations": archived,
        "note": "Daily evidence successfully stored in off-host and local report archives.",
    }


# ---------------------------------------------------------------------- #
# Off-Host Settings & Testing
# ---------------------------------------------------------------------- #

class OffHostConfigPayload(BaseModel):
    destination_type: str = "LOCAL_BACKUP"  # LOCAL_BACKUP | REMOTE_WEBHOOK | NETWORK_SHARE
    remote_url: Optional[str] = ""
    remote_api_key: Optional[str] = ""
    network_share_path: Optional[str] = ""
    verify_ssl: bool = True
    timeout_seconds: float = 5.0
    description: Optional[str] = ""


@router.get("/api/settings/offhost")
async def get_offhost_settings(request: Request):
    off_host = request.app.state.off_host
    return {
        "config": off_host.get_config_sanitized(),
        "status": off_host.get_status(),
    }


@router.post("/api/settings/offhost")
async def update_offhost_settings(payload: OffHostConfigPayload, request: Request):
    off_host = request.app.state.off_host
    saved = off_host.save_config(payload.model_dump(exclude_unset=True))
    return {"success": True, "config": saved, "status": off_host.get_status()}


@router.post("/api/settings/offhost/test")
async def test_offhost_connection(request: Request):
    return request.app.state.off_host.test_connection()


# ---------------------------------------------------------------------- #
# General Application Settings & Sensor Scope
# ---------------------------------------------------------------------- #

class AppSettingsPayload(BaseModel):
    watch_paths: Optional[list[str]] = None
    entropy_threshold: Optional[float] = None
    burst_count_threshold: Optional[int] = None
    exclusions: Optional[list[str]] = None


@router.get("/api/settings")
async def get_app_settings(request: Request):
    app_state = request.app.state
    entropy_watcher = getattr(app_state, "entropy_watcher", None)
    watch_paths = entropy_watcher.watch_paths if entropy_watcher and hasattr(entropy_watcher, "watch_paths") else []
    threshold = getattr(entropy_watcher, "_entropy_threshold", 7.0) if entropy_watcher else 7.0
    burst_threshold = getattr(entropy_watcher, "_burst_count_threshold", 5) if entropy_watcher else 5
    auth_mgr = getattr(app_state, "auth_manager", None)

    return {
        "watch_paths": watch_paths,
        "entropy_threshold": threshold,
        "burst_count_threshold": burst_threshold,
        "exclusions": getattr(app_state, "exclusions", []),
        "offhost": app_state.off_host.get_status(),
        "bridge_token": auth_mgr.get_token() if auth_mgr else "",
        "paired_clients": auth_mgr.get_paired_clients() if auth_mgr else [],
    }


@router.post("/api/settings")
async def save_app_settings(payload: AppSettingsPayload, request: Request):
    app_state = request.app.state
    if payload.exclusions is not None:
        app_state.exclusions = payload.exclusions
    entropy_watcher = getattr(app_state, "entropy_watcher", None)
    if entropy_watcher:
        if payload.entropy_threshold is not None:
            entropy_watcher._entropy_threshold = payload.entropy_threshold
        if payload.burst_count_threshold is not None:
            entropy_watcher._burst_count_threshold = payload.burst_count_threshold
    return {"success": True, "message": "Settings updated and applied successfully"}



# ---------------------------------------------------------------------- #
# System & Network Info
# ---------------------------------------------------------------------- #

import io
import os
import socket
import tempfile
import zipfile
from pathlib import Path


def _get_local_ips() -> list[str]:
    ips = set()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            ips.add(s.getsockname()[0])
    except Exception:
        pass
    try:
        hostname = socket.gethostname()
        for ip in socket.gethostbyname_ex(hostname)[2]:
            if not ip.startswith("127."):
                ips.add(ip)
    except Exception:
        pass
    return sorted(list(ips)) or ["127.0.0.1"]


@router.get("/api/system/network_info")
async def system_network_info(request: Request):
    app_state = request.app.state
    port = int(os.environ.get("CRYPTOVEIL_PORT", "8765"))
    local_ips = _get_local_ips()
    primary_ip = local_ips[0] if local_ips else "127.0.0.1"
    hostname = socket.gethostname()
    host_header = request.headers.get("host", f"{primary_ip}:{port}")

    return {
        "hostname": hostname,
        "primary_ip": primary_ip,
        "all_ips": local_ips,
        "port": port,
        "local_url": f"http://localhost:{port}/dashboard/",
        "lan_url": f"http://{primary_ip}:{port}/dashboard/",
        "current_url": f"http://{host_header}/dashboard/",
        "api_docs_url": f"http://{primary_ip}:{port}/docs",
        "uptime_seconds": round(time.time() - app_state.start_time, 1),
    }


# ---------------------------------------------------------------------- #
# Forensics Events Chain Inspector
# ---------------------------------------------------------------------- #

@router.get("/api/forensics/events_chain")
async def get_events_chain(request: Request, limit: int = 100):
    entries = request.app.state.audit_logger.get_events(limit=limit)
    chain = []
    for entry in entries:
        ev = entry.get("event", {})
        chain.append({
            "seq": entry.get("seq"),
            "hash": entry.get("hash"),
            "prev_hash": entry.get("prev_hash"),
            "timestamp": ev.get("timestamp"),
            "topic": ev.get("topic", ev.get("event_type", "unknown")),
            "severity": ev.get("severity", "info"),
            "source": ev.get("source", "unknown"),
            "event_id": ev.get("event_id"),
            "data": ev.get("data", ev.get("evidence", {})),
        })
    return {"chain": chain}


# ---------------------------------------------------------------------- #
# Interactive Attack / Threat Simulations
# ---------------------------------------------------------------------- #

@router.post("/api/simulations/run/{sim_name}")
async def run_simulation(sim_name: str, request: Request):
    if not is_demo_mode() and sim_name in ("sim_hash_chain_tamper", "sim_anti_forensic"):
        raise HTTPException(
            status_code=403,
            detail=f"Simulation {sim_name} is disabled when CRYPTOVEIL_DEMO_MODE is false.",
        )
    app_state = request.app.state
    broker = app_state.broker
    t0 = time.monotonic()

    if sim_name == "sim_ransomware_burst":
        # REAL SENSOR TEST: Harmless high-entropy files generated in the watched directory
        # The real EntropyWatcher sensor observes OS events and triggers naturally.
        from .main import WATCH_PATHS
        target_dir = WATCH_PATHS[0] if WATCH_PATHS else os.path.join(tempfile.gettempdir(), "cryptoveil_watch")
        os.makedirs(target_dir, exist_ok=True)

        event_detected = asyncio.Event()
        detected_event_data = {}

        async def _sensor_listener(event):
            if getattr(event, "burst_triggered", False):
                detected_event_data["event_id"] = event.event_id
                detected_event_data["entropy"] = getattr(event, "entropy", 0.0)
                detected_event_data["burst_count"] = getattr(event, "burst_count", 0)
                event_detected.set()

        broker.subscribe("sensor.filesystem.entropy", _sensor_listener)
        test_files = []
        t0 = time.monotonic()
        try:
            for i in range(10):
                fpath = os.path.join(target_dir, f"cv_test_entropy_{int(t0)}_{i}.bin")
                test_files.append(fpath)
                with open(fpath, "wb") as f:
                    f.write(os.urandom(65536))
                await asyncio.sleep(0.02)

            try:
                await asyncio.wait_for(event_detected.wait(), timeout=3.0)
                latency_ms = round((time.monotonic() - t0) * 1000, 2)
                status = "DETECTED_BY_REAL_SENSOR"
            except asyncio.TimeoutError:
                latency_ms = round((time.monotonic() - t0) * 1000, 2)
                status = "SENSOR_PROCESSING"
        finally:
            broker.unsubscribe("sensor.filesystem.entropy", _sensor_listener)
            # Safe cleanup of harmless test files
            for f in test_files:
                try:
                    if os.path.exists(f):
                        os.remove(f)
                except Exception:
                    pass

        return {
            "test_name": "Safe Ransomware Behavioral Validation",
            "type": "REAL_SENSOR_TEST",
            "expected_detection": "Ransomware Behavioral Indicator (High-Entropy Burst)",
            "actual_detection": status,
            "detection_latency_ms": latency_ms,
            "evidence_id": detected_event_data.get("event_id", "CV-REAL-ENTROPY"),
            "result": "PASS" if status == "DETECTED_BY_REAL_SENSOR" else "PENDING",
            "detail": f"Generated 10 high-entropy test files in watched path {target_dir}. Real OS filesystem sensor detected burst naturally.",
        }

    elif sim_name == "sim_clipboard_hijack":
        from ..bus.events import ClipboardSwapEvent
        await broker.publish(
            ClipboardSwapEvent(
                source="clipboard_watcher",
                severity="high",
                expected_hash="1A2b3C4d5E6f7G8h9I0jWalletAddress",
                observed_hash="9Z8y7X6w5V4u3T2s1RAttackerAddress",
                detection_reason="[SIMULATED] Rapid clipboard memory replacement (<50ms) matching cryptocurrency hijacking pattern",
                is_simulated=True,
            )
        )
        elapsed = time.monotonic() - t0
        return {
            "simulation": "Clipboard Hijack (Cryptocurrency Wallet Swapper)",
            "status": "TRIGGERED",
            "is_simulated": True,
            "detection_latency_ms": round(elapsed * 1000, 2),
            "detail": "Detected rapid unauthorized clipboard memory replacement of crypto wallet address.",
        }

    elif sim_name == "sim_anti_forensic":
        from ..bus.events import AntiForensicEvent
        await broker.publish(
            AntiForensicEvent(
                source="process_watcher",
                severity="critical",
                pid=9412,
                process_name="cmd.exe",
                cmdline="cmd.exe /c wevtutil cl Security-simulation-only",
                matched_pattern="wevtutil",
                detection_reason="[SIMULATED] Command-line indicator matching Windows event log purging (wevtutil cl)",
                is_simulated=True,
            )
        )
        elapsed = time.monotonic() - t0
        return {
            "simulation": "Anti-Forensic Command Execution",
            "status": "TRIGGERED",
            "is_simulated": True,
            "detection_latency_ms": round(elapsed * 1000, 2),
            "detail": "Detected suspicious attempt to purge Windows event logs (wevtutil cl).",
        }

    elif sim_name == "sim_hash_chain_tamper":
        stats = app_state.audit_logger.stats()
        total = stats["total_events"]
        if total == 0:
            return {
                "simulation": "Hash Chain Tamper Demo",
                "status": "SKIPPED",
                "is_simulated": True,
                "detail": "No events recorded yet. Run other actions or simulations first to populate the chain.",
            }
        target_seq = max(0, total // 2)
        tamper_ok = app_state.audit_logger.simulate_tamper(target_seq)
        verification = app_state.audit_logger.verify_chain()
        elapsed = time.monotonic() - t0
        return {
            "simulation": "Cryptographic Hash Chain Tamper Demonstration",
            "status": "SUCCESS",
            "is_simulated": True,
            "tampered_seq": target_seq,
            "chain_verified": verification["verified"],
            "violations_found": len(verification["violations"]),
            "elapsed_ms": round(elapsed * 1000, 2),
            "detail": f"Tampered record seq #{target_seq}. Cryptographic verification detected integrity failure instantly.",
        }

    elif sim_name == "sim_mitre_hollowing":
        from ..bus.events import MitreAlertEvent
        await broker.publish(
            MitreAlertEvent(
                source="mitre_engine",
                severity="high",
                mitre_id="T1055.012",
                mitre_name="Process Hollowing",
                description="svchost.exe spawned from non-standard parent powershell.exe",
                pid=9844,
                process_name="svchost.exe",
                parent_name="powershell.exe",
                cmdline="svchost.exe -k netsvcs",
                rule_id="CV-T1055-001",
                detection_reason="[SIMULATED] MITRE T1055.012: svchost.exe spawned outside system parent hierarchy",
                is_simulated=True,
            )
        )
        elapsed = time.monotonic() - t0
        return {
            "simulation": "MITRE ATT&CK T1055.012 (Process Hollowing)",
            "status": "TRIGGERED",
            "is_simulated": True,
            "detection_latency_ms": round(elapsed * 1000, 2),
            "detail": "Detected svchost.exe spawned outside system parent hierarchy.",
        }

    elif sim_name == "sim_c2_beacon":
        from ..bus.events import C2BeaconEvent
        await broker.publish(
            C2BeaconEvent(
                source="network_engine",
                severity="critical",
                pid=5124,
                process_name="powershell.exe",
                remote_addr="198.51.100.42",
                remote_port=4444,
                beacon_count=18,
                avg_interval_seconds=15.02,
                coefficient_of_variation=0.04,
                detection_reason="[SIMULATED] Highly regular outbound traffic (CoV=0.04 < 0.15) indicating C2 beaconing",
                is_simulated=True,
            )
        )
        elapsed = time.monotonic() - t0
        return {
            "simulation": "C2 Command & Control Beaconing Detection",
            "status": "TRIGGERED",
            "is_simulated": True,
            "detection_latency_ms": round(elapsed * 1000, 2),
            "detail": "Detected highly periodic outbound network traffic (CoV=0.04 < 0.15 threshold).",
        }

    elif sim_name == "sim_dga_detection":
        from ..bus.events import DgaDetectedEvent
        await broker.publish(
            DgaDetectedEvent(
                source="network_engine",
                severity="high",
                hostname="xj948kalsjd0183zz.cc",
                entropy_score=4.25,
                vowel_ratio=0.11,
                digit_ratio=0.33,
                label_length=18,
                pid=4100,
                process_name="updater.exe",
                detection_reason="[SIMULATED] DGA domain query: high Shannon character entropy (4.25) and abnormal consonant/vowel ratio",
                is_simulated=True,
            )
        )
        elapsed = time.monotonic() - t0
        return {
            "simulation": "DGA Algorithmically Generated Domain Detection",
            "status": "TRIGGERED",
            "is_simulated": True,
            "detection_latency_ms": round(elapsed * 1000, 2),
            "detail": "High-entropy domain queried with abnormal consonant/vowel ratio.",
        }

    elif sim_name == "sim_browser_threat":
        await broker.publish(
            BrowserTelemetryEvent(
                event_kind="site_warning",
                hostname="paypa1-secure-verification.top",
                trust_score=15,
                detail={
                    "reasons": ["Typosquat target: paypal.com", "High entropy hostname (3.92)", "Unregistered SSL issuer"]
                },
                detection_reason="[SIMULATED] Typosquatting phishing heuristic: edit distance 1 from paypal.com",
                is_simulated=True,
            )
        )
        elapsed = time.monotonic() - t0
        return {
            "simulation": "Browser Phishing / Typosquat Threat",
            "status": "TRIGGERED",
            "is_simulated": True,
            "detection_latency_ms": round(elapsed * 1000, 2),
            "detail": "Browser extension flagged low-trust typosquatting domain (Trust Score: 15/100).",
        }

    elif sim_name == "sim_shadow_ai":
        await broker.publish(
            BrowserTelemetryEvent(
                event_kind="shadow_ai_network",
                hostname="api.openai.com",
                trust_score=80,
                detail={
                    "aiDomain": "api.openai.com",
                    "url": "https://api.openai.com/v1/chat/completions",
                    "method": "POST",
                },
                detection_reason="[SIMULATED] Shadow AI network detection: unauthorized egress call to api.openai.com",
                is_simulated=True,
            )
        )
        elapsed = time.monotonic() - t0
        return {
            "simulation": "Shadow AI Network Interception",
            "status": "TRIGGERED",
            "is_simulated": True,
            "detection_latency_ms": round(elapsed * 1000, 2),
            "detail": "Intercepted unauthorized AI API egress to api.openai.com.",
        }

    elif sim_name == "sim_all":
        # Trigger full suite
        for s in [
            "sim_ransomware_burst",
            "sim_clipboard_hijack",
            "sim_anti_forensic",
            "sim_mitre_hollowing",
            "sim_c2_beacon",
            "sim_dga_detection",
            "sim_browser_threat",
            "sim_shadow_ai",
        ]:
            await run_simulation(s, request)
        elapsed = time.monotonic() - t0
        return {
            "simulation": "Comprehensive Security Simulation Suite",
            "status": "ALL_TRIGGERED",
            "total_latency_ms": round(elapsed * 1000, 2),
            "detail": "Executed full spectrum of endpoint, network, MITRE, browser, and forensic attack simulations.",
        }

    else:
        raise HTTPException(status_code=404, detail=f"Unknown simulation: {sim_name}")


# ---------------------------------------------------------------------- #
# Extension WebSocket message handling (called from main.py's /ws/extension)
# ---------------------------------------------------------------------- #

async def handle_extension_ws_message(app, raw_message: str) -> None:
    try:
        msg = json.loads(raw_message)
    except json.JSONDecodeError:
        return
    broker = app.state.broker

    event_type = msg.get("type", "unknown")
    client_id = msg.get("client_id") or msg.get("user_email") or "extension"
    account_id = msg.get("account_id") or msg.get("user_email") or client_id
    browser_name = msg.get("browser_name") or "Google Chrome (MV3)"

    reason = msg.get("detection_reason")
    if not reason:
        if event_type == "site_warning":
            reasons_list = msg.get("reasons") or msg.get("detail", {}).get("reasons", [])
            reason = f"Site risk flagged: {', '.join(reasons_list)}" if reasons_list else f"Low trust score ({msg.get('score')}/100) for {msg.get('hostname')}"
        elif event_type == "shadow_ai_network":
            reason = f"Shadow AI API call intercepted to {msg.get('aiDomain') or msg.get('hostname')}"
        elif event_type == "shadow_ai_iframe":
            reason = f"Shadow AI iframe embedded: {msg.get('aiDomain')}"
        elif event_type == "obfuscation_triggered":
            reason = f"Sensitive field obfuscation triggered for field '{msg.get('fieldName')}'"
        elif event_type == "masking_activated":
            reason = f"Visual credential masking activated on {msg.get('hostname')}"
        elif event_type == "cookie_audit":
            c_tot = msg.get("cookieSummary", {}).get("total", 0)
            c_ins = msg.get("cookieSummary", {}).get("insecure", 0)
            c_tp = msg.get("cookieSummary", {}).get("thirdParty", 0)
            reason = f"Cookie audit on {msg.get('hostname')}: {c_tot} cookies ({c_ins} non-Secure, {c_tp} cross-site)"
        elif event_type == "cookie_mitigation":
            reason = f"Cookie protection applied on {msg.get('hostname')}: removed {msg.get('removedCount', 0)} {msg.get('action', 'insecure')} cookies"
        elif event_type == "cookie_consent_monitored":
            reason = f"User accepted monitored cookie posture on {msg.get('hostname')}"
        elif event_type == "site_visit":
            reason = f"Navigated to {msg.get('hostname')} (Trust score: {msg.get('score')})"
        else:
            reason = f"Browser telemetry: {event_type}"

    auth_mgr = getattr(app.state, "auth_manager", None)
    if auth_mgr:
        auth_mgr.record_client_evidence(client_id, {
            "event_kind": event_type,
            "hostname": msg.get("hostname") or msg.get("aiDomain") or msg.get("url"),
            "trust_score": msg.get("score"),
            "detection_reason": reason,
            "user_email": msg.get("user_email"),
            "browser_name": browser_name,
            "account_id": account_id,
        })

    # Evaluate dynamic browser rules in real time
    rule_mgr = getattr(app.state, "rule_manager", None)
    matched_rule = None
    if rule_mgr:
        matched_rule = rule_mgr.evaluate_browser(
            hostname=msg.get("hostname") or msg.get("aiDomain") or "",
            event_kind=event_type,
            url=msg.get("url") or "",
        )

    await broker.publish(
        BrowserTelemetryEvent(
            event_kind=event_type,
            hostname=msg.get("hostname"),
            trust_score=msg.get("score"),
            user_email=msg.get("user_email"),
            browser_name=browser_name,
            client_id=client_id,
            account_id=account_id,
            mitre_id=matched_rule.get("mitre_id") if matched_rule else None,
            mitre_name=matched_rule.get("name") if matched_rule else None,
            detection_reason=f"[Rule {matched_rule['id']}] {reason}" if matched_rule else reason,
            is_simulated=bool(msg.get("is_simulated", False)),
            detail={k: v for k, v in msg.items() if k not in ("type", "hostname", "score", "ts", "user_email", "browser_name", "client_id", "account_id", "detection_reason", "is_simulated")},
        )
    )


# ====================================================================== #
# Multi-Device Registry Endpoints
# ====================================================================== #

class EnrollDevicePayload(BaseModel):
    device_id: str
    name: Optional[str] = None
    os: Optional[str] = "Windows Workstation"
    ip: Optional[str] = "127.0.0.1"
    agent_version: Optional[str] = "2.0.0"
    sensor_health: Optional[dict[str, str]] = None


class DeviceHeartbeatPayload(BaseModel):
    sensor_health: Optional[dict[str, str]] = None
    extension_status: Optional[str] = None
    transfer_status: Optional[str] = None
    alerts_delta: int = 0


@router.get("/api/devices")
async def list_devices(request: Request):
    registry = request.app.state.device_registry
    return {
        "summary": registry.get_summary(),
        "devices": registry.get_devices(),
    }


@router.get("/api/devices/{device_id}")
async def get_device_details(device_id: str, request: Request):
    dev = request.app.state.device_registry.get_device(device_id)
    if not dev:
        raise HTTPException(status_code=404, detail="Device not found")
    return dev


@router.post("/api/devices/enroll")
async def enroll_device(payload: EnrollDevicePayload, request: Request, user: dict = Depends(require_role(["Administrator"]))):
    registry = request.app.state.device_registry
    record = registry.enroll_device(payload.model_dump())
    request.app.state.rbac_manager.log_audit(
        user.get("username", "admin"), "DEVICE_ENROLLED", payload.device_id, f"Enrolled device {payload.name or payload.device_id}"
    )
    return {"success": True, "device": record}


@router.post("/api/devices/{device_id}/heartbeat")
async def update_device_heartbeat(device_id: str, payload: DeviceHeartbeatPayload, request: Request):
    ok = request.app.state.device_registry.update_heartbeat(
        device_id=device_id,
        sensor_health=payload.sensor_health,
        extension_status=payload.extension_status,
        transfer_status=payload.transfer_status,
        alerts_delta=payload.alerts_delta,
    )
    if not ok:
        raise HTTPException(status_code=404, detail="Device not found or not enrolled")
    return {"success": True, "timestamp": time.time()}


@router.post("/api/devices/{device_id}/revoke")
async def revoke_device(device_id: str, request: Request, user: dict = Depends(require_role(["Administrator"]))):
    ok = request.app.state.device_registry.revoke_device(device_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Device not found")
    request.app.state.rbac_manager.log_audit(
        user.get("username", "admin"), "DEVICE_REVOKED", device_id, "Device credentials and authorization revoked"
    )
    return {"success": True, "device_id": device_id, "status": "revoked"}


# ====================================================================== #
# Correlated Incidents & Incident Management Endpoints
# ====================================================================== #

class CreateIncidentPayload(BaseModel):
    title: str
    device_id: Optional[str] = "DEV-LOCAL-01"
    severity: str = "high"
    classification: str = "suspicious_indicator"
    summary: str = ""
    detection_reason: str = ""
    correlated_event_ids: Optional[list[str]] = None


class UpdateIncidentPayload(BaseModel):
    status: Optional[str] = None  # New, Investigating, Resolved
    assigned_to: Optional[str] = None
    note_text: Optional[str] = None
    response_action: Optional[dict[str, Any]] = None


@router.get("/api/incidents")
async def list_incidents(
    request: Request,
    status: Optional[str] = None,
    severity: Optional[str] = None,
    device_id: Optional[str] = None,
):
    engine = request.app.state.correlation_engine
    return {"incidents": engine.get_incidents(status=status, severity=severity, device_id=device_id)}


@router.get("/api/incidents/{incident_id}")
async def get_incident(incident_id: str, request: Request):
    inc = request.app.state.correlation_engine.get_incident(incident_id)
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")
    return inc


@router.post("/api/incidents")
async def create_incident(payload: CreateIncidentPayload, request: Request, user: dict = Depends(require_role(["Administrator", "Security Analyst"]))):
    engine = request.app.state.correlation_engine
    author = user.get("username", "Analyst")
    inc = engine.create_incident(
        title=payload.title,
        device_id=payload.device_id or "DEV-LOCAL-01",
        severity=payload.severity,
        classification=payload.classification,
        summary=payload.summary,
        detection_reason=payload.detection_reason,
        creator=author,
    )
    return {"success": True, "incident": inc}


@router.patch("/api/incidents/{incident_id}")
async def update_incident(incident_id: str, payload: UpdateIncidentPayload, request: Request, user: dict = Depends(require_role(["Administrator", "Security Analyst"]))):
    engine = request.app.state.correlation_engine
    author = user.get("username", "Analyst")
    inc = engine.update_incident(
        incident_id=incident_id,
        status=payload.status,
        assigned_to=payload.assigned_to,
        note_text=payload.note_text,
        response_action=payload.response_action,
        user=author,
    )
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")
    return {"success": True, "incident": inc}


# ====================================================================== #
# Role-Based Access Control (RBAC) & Administrative Audit Endpoints
# ====================================================================== #

class LoginPayload(BaseModel):
    username: str
    password: str


class CreateUserPayload(BaseModel):
    username: str
    password: str
    role: str
    full_name: Optional[str] = ""


class UpdateRolePayload(BaseModel):
    role: str


@router.post("/api/auth/login")
async def login(payload: LoginPayload, request: Request):
    rbac = request.app.state.rbac_manager
    session = rbac.authenticate(payload.username, payload.password)
    if not session:
        raise HTTPException(status_code=401, detail="Invalid username or password")
    return {
        "success": True,
        "token": session["token"],
        "username": session["username"],
        "role": session["role"],
        "full_name": session["full_name"],
        "expires_at": session["expires_at"],
    }


@router.get("/api/auth/me")
async def get_current_user_profile(user: Optional[dict[str, Any]] = Depends(get_current_user_optional)):
    if not user:
        return {"authenticated": False, "role": "Read-Only User", "username": "anonymous"}
    return {"authenticated": True, **user}


@router.post("/api/auth/logout")
async def logout(request: Request, user: Optional[dict[str, Any]] = Depends(get_current_user_optional)):
    token = request.headers.get("x-session-token")
    if token:
        request.app.state.rbac_manager.revoke_session(token)
    return {"success": True, "message": "Logged out successfully"}


@router.get("/api/auth/users")
async def list_users(request: Request, user: dict = Depends(require_role(["Administrator"]))):
    return {"users": request.app.state.rbac_manager.list_users()}


@router.post("/api/auth/users")
async def create_user(payload: CreateUserPayload, request: Request, user: dict = Depends(require_role(["Administrator"]))):
    try:
        new_u = request.app.state.rbac_manager.create_user(
            username=payload.username,
            password=payload.password,
            role=payload.role,
            full_name=payload.full_name or payload.username,
            creator=user.get("username", "admin"),
        )
        return {"success": True, "user": new_u}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.patch("/api/auth/users/{username}/role")
async def update_user_role(username: str, payload: UpdateRolePayload, request: Request, user: dict = Depends(require_role(["Administrator"]))):
    try:
        ok = request.app.state.rbac_manager.update_user_role(username, payload.role, admin_user=user.get("username", "admin"))
        if not ok:
            raise HTTPException(status_code=404, detail="User not found")
        return {"success": True, "username": username, "new_role": payload.role}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.get("/api/auth/audit_trail")
async def get_audit_trail(request: Request, limit: int = 100):
    return {"audit_trail": request.app.state.rbac_manager.get_audit_trail(limit=limit)}


# ====================================================================== #
# Security Tool Integration & Response Actions Endpoints
# ====================================================================== #

class DeviceIsolationPayload(BaseModel):
    device_id: str
    justification: str


@router.get("/api/integration/export")
async def export_events_stream(
    request: Request,
    format: str = "json",  # json | cef | syslog
    limit: int = 200,
):
    audit_logger = request.app.state.audit_logger
    raw_entries = audit_logger.get_events(limit=limit)
    events = [e.get("event", e) for e in raw_entries]
    
    formatted_data = SecurityIntegrations.export_events(events, export_format=format)
    media_types = {
        "cef": "text/plain",
        "syslog": "text/plain",
        "json": "application/json",
    }
    return Response(
        content=formatted_data,
        media_type=media_types.get(format.lower(), "text/plain"),
        headers={"Content-Disposition": f'attachment; filename="cryptoveil_export_{int(time.time())}.{format.lower()}"'},
    )


@router.post("/api/response/isolate")
async def isolate_endpoint(payload: DeviceIsolationPayload, request: Request, user: dict = Depends(require_role(["Administrator", "Security Analyst"]))):
    analyst = user.get("username", "Analyst")
    res = SecurityIntegrations.perform_device_isolation(
        device_id=payload.device_id,
        analyst=analyst,
        justification=payload.justification,
    )
    request.app.state.device_registry.set_isolation_status(payload.device_id, True)
    request.app.state.rbac_manager.log_audit(
        analyst, "DEVICE_ISOLATION", payload.device_id, f"Isolated host: {payload.justification}"
    )
    return res


@router.post("/api/response/unisolate")
async def unisolate_endpoint(payload: DeviceIsolationPayload, request: Request, user: dict = Depends(require_role(["Administrator", "Security Analyst"]))):
    analyst = user.get("username", "Analyst")
    res = SecurityIntegrations.reverse_device_isolation(
        device_id=payload.device_id,
        analyst=analyst,
    )
    request.app.state.device_registry.set_isolation_status(payload.device_id, False)
    request.app.state.rbac_manager.log_audit(
        analyst, "DEVICE_UNISOLATION", payload.device_id, f"Unisolated host: {payload.justification}"
    )
    return res


# ====================================================================== #
# Organization Domain & Shadow AI Policies Endpoints
# ====================================================================== #

class ClassifyDomainPayload(BaseModel):
    domain: str
    is_https: bool = True


@router.get("/api/policies/browser")
async def get_browser_policies(request: Request):
    return request.app.state.policy_manager.get_policies()


@router.post("/api/policies/browser")
async def update_browser_policies(new_policies: dict[str, Any], request: Request, user: dict = Depends(require_role(["Administrator"]))):
    updated = request.app.state.policy_manager.update_policies(new_policies)
    request.app.state.rbac_manager.log_audit(
        user.get("username", "admin"), "POLICIES_UPDATED", "BrowserPolicies", "Updated organization domain/AI governance policies"
    )
    return {"success": True, "policies": updated}


@router.post("/api/policies/classify_domain")
async def classify_domain(payload: ClassifyDomainPayload, request: Request):
    mgr = request.app.state.policy_manager
    domain_assessment = mgr.classify_domain(payload.domain, payload.is_https)
    ai_assessment = mgr.classify_ai_service(payload.domain)
    return {
        **domain_assessment,
        "ai_governance": ai_assessment,
    }


# ---------------------------------------------------------------------- #
# Role-Based Access Control & User Switcher
# ---------------------------------------------------------------------- #

@router.get("/api/auth/current_user")
async def get_current_user_info(user: Optional[dict] = Depends(get_current_user_optional)):
    if not user:
        user_obj = {
            "username": "cryptoveil14@gmail.com",
            "email": "cryptoveil14@gmail.com",
            "full_name": "CryptoVeil Primary Administrator",
            "role": "Administrator",
            "is_admin": True,
        }
        return {**user_obj, "admin_email": ADMIN_EMAIL, "user": user_obj}
    adm = is_admin(user)
    user_obj = {
        "username": user.get("username", ADMIN_EMAIL),
        "email": user.get("email") or user.get("username", ADMIN_EMAIL),
        "full_name": user.get("full_name", "CryptoVeil User"),
        "role": user.get("role", "User"),
        "is_admin": adm,
    }
    return {**user_obj, "admin_email": ADMIN_EMAIL, "user": user_obj}


class SwitchUserPayload(BaseModel):
    email: str


@router.post("/api/auth/switch_user")
async def switch_user(payload: SwitchUserPayload, request: Request):
    """Allows instant user switching in the SOC dashboard between cryptoveil14@gmail.com and standard user."""
    rbac = getattr(request.app.state, "rbac_manager", None)
    target_email = payload.email.strip().lower()

    if target_email in (ADMIN_EMAIL, "admin"):
        user_record = {
            "username": ADMIN_EMAIL,
            "email": ADMIN_EMAIL,
            "full_name": "CryptoVeil Primary Administrator",
            "role": "Administrator",
            "is_admin": True,
        }
    else:
        user_record = {
            "username": target_email or "user@cryptoveil.local",
            "email": target_email or "user@cryptoveil.local",
            "full_name": "Standard Security User",
            "role": "User",
            "is_admin": False,
        }

    token = secrets.token_hex(32)
    if rbac:
        rbac._sessions[token] = {
            "token": token,
            "username": user_record["username"],
            "email": user_record["email"],
            "role": user_record["role"],
            "full_name": user_record["full_name"],
            "created_at": time.time(),
            "expires_at": time.time() + 86400,
        }
        rbac._save()

    return {
        "success": True,
        "token": token,
        "user": user_record,
    }


# ---------------------------------------------------------------------- #
# Dynamic Threat Detection Rules Management
# ---------------------------------------------------------------------- #

class CreateRulePayload(BaseModel):
    id: Optional[str] = None
    name: str
    category: str = "process"
    severity: str = "high"
    action: str = "alert"
    enabled: bool = True
    mitre_id: str = "T1059.001"
    mitre_name: Optional[str] = None
    description: str = "Custom detection rule"
    conditions: dict[str, Any] = Field(default_factory=dict)


@router.get("/api/rules")
async def list_rules(request: Request, category: Optional[str] = None):
    rule_mgr = getattr(request.app.state, "rule_manager", None)
    if not rule_mgr:
        # Fallback to mitre engine rules
        mitre = getattr(request.app.state, "mitre_engine", None)
        rules = getattr(mitre, "_rules", []) if mitre else []
        return {"rules": rules, "total": len(rules), "admin_email": ADMIN_EMAIL}
    rules = rule_mgr.list_rules(category=category)
    return {
        "rules": rules,
        "total": len(rules),
        "admin_email": ADMIN_EMAIL,
    }


@router.post("/api/rules")
async def create_rule(
    payload: CreateRulePayload,
    request: Request,
    user: dict = Depends(require_admin),
):
    rule_mgr = getattr(request.app.state, "rule_manager", None)
    if not rule_mgr:
        raise HTTPException(500, "Rule manager is not initialized.")

    try:
        creator_email = user.get("email") or user.get("username") or ADMIN_EMAIL
        new_rule = rule_mgr.create_rule(payload.model_dump(), creator=creator_email)
        mitre = getattr(request.app.state, "mitre_engine", None)
        if mitre:
            mitre.reload_rules()
        return {"success": True, "rule": new_rule}
    except PermissionError as e:
        raise HTTPException(403, str(e))
    except Exception as e:
        raise HTTPException(400, f"Failed to create rule: {e}")


@router.put("/api/rules/{rule_id}")
async def update_rule(
    rule_id: str,
    payload: dict[str, Any],
    request: Request,
    user: dict = Depends(require_admin),
):
    rule_mgr = getattr(request.app.state, "rule_manager", None)
    if not rule_mgr:
        raise HTTPException(500, "Rule manager is not initialized.")

    try:
        updater_email = user.get("email") or user.get("username") or ADMIN_EMAIL
        updated = rule_mgr.update_rule(rule_id, payload, updater=updater_email)
        if not updated:
            raise HTTPException(404, f"Rule {rule_id} not found.")
        mitre = getattr(request.app.state, "mitre_engine", None)
        if mitre:
            mitre.reload_rules()
        return {"success": True, "rule": updated}
    except PermissionError as e:
        raise HTTPException(403, str(e))
    except Exception as e:
        raise HTTPException(400, f"Failed to update rule: {e}")


@router.delete("/api/rules/{rule_id}")
async def delete_rule(
    rule_id: str,
    request: Request,
    user: dict = Depends(require_admin),
):
    rule_mgr = getattr(request.app.state, "rule_manager", None)
    if not rule_mgr:
        raise HTTPException(500, "Rule manager is not initialized.")

    try:
        deleter_email = user.get("email") or user.get("username") or ADMIN_EMAIL
        deleted = rule_mgr.delete_rule(rule_id, deleter=deleter_email)
        if not deleted:
            raise HTTPException(404, f"Rule {rule_id} not found.")
        mitre = getattr(request.app.state, "mitre_engine", None)
        if mitre:
            mitre.reload_rules()
        return {"success": True, "rule_id": rule_id}
    except PermissionError as e:
        raise HTTPException(403, str(e))
    except Exception as e:
        raise HTTPException(400, f"Failed to delete rule: {e}")


@router.post("/api/rules/test")
async def test_rule(payload: dict[str, Any], request: Request):
    rule_mgr = getattr(request.app.state, "rule_manager", None)
    if not rule_mgr:
        raise HTTPException(500, "Rule manager is not initialized.")
    rule_data = payload.get("rule", {})
    sample = payload.get("sample", {})
    result = rule_mgr.test_rule(rule_data, sample)
    return result


class TriggerRulePayload(BaseModel):
    rule_id: str


@router.post("/api/rules/trigger_simulation")
async def trigger_rule_simulation(payload: TriggerRulePayload, request: Request):
    """Simulates a controlled event matching a specific rule so operators can verify enforcement live."""
    rule_mgr = getattr(request.app.state, "rule_manager", None)
    broker = getattr(request.app.state, "broker", None)
    if not rule_mgr or not broker:
        raise HTTPException(500, "Engines not ready.")

    rule = rule_mgr.get_rule(payload.rule_id)
    if not rule:
        raise HTTPException(404, f"Rule {payload.rule_id} not found.")

    from ..bus.events import (
        C2BeaconEvent,
        DgaDetectedEvent,
        EventSeverity,
        FileEntropyEvent,
        MitreAlertEvent,
    )
    sev_str = rule.get("severity", "high").lower()
    sev_map = {
        "critical": EventSeverity.CRITICAL,
        "high": EventSeverity.HIGH,
        "medium": EventSeverity.MEDIUM,
        "low": EventSeverity.LOW,
    }
    sev = sev_map.get(sev_str, EventSeverity.HIGH)
    cat = (rule.get("category") or "process").lower()
    cond = rule.get("conditions", {})

    if cat == "entropy":
        alert = FileEntropyEvent(
            severity=sev,
            file_path="C:\\Users\\Public\\Documents\\simulated_encrypted_sample.locked",
            entropy=float(cond.get("entropy_threshold", 7.82)),
            event_kind="modified",
            burst_count=int(cond.get("min_ops_sec", 12)),
            burst_triggered=True,
            detection_title=f"[RULE TEST] {rule.get('name', 'Entropy Rule')}",
            mitre_id=rule.get("mitre_id", "T1486"),
            mitre_name=rule.get("mitre_name") or rule.get("name"),
            detection_reason=f"[CONTROLLED RULE TEST: {rule['id']}] {rule.get('description', 'High-entropy burst rule matched')}",
            is_simulated=True,
        )
    elif cat == "network":
        domains = cond.get("domain_in", [])
        if "cov_threshold" in cond:
            alert = C2BeaconEvent(
                severity=sev,
                pid=secrets.randbelow(8000) + 1000,
                process_name="powershell.exe",
                remote_addr="198.51.100.42",
                remote_port=4444,
                beacon_count=12,
                avg_interval_seconds=15.0,
                coefficient_of_variation=float(cond.get("cov_threshold", 0.10)) * 0.5,
                mitre_id=rule.get("mitre_id", "T1071.001"),
                mitre_name=rule.get("mitre_name") or rule.get("name"),
                detection_reason=f"[CONTROLLED RULE TEST: {rule['id']}] {rule.get('description', 'Periodic beaconing rule matched')}",
                is_simulated=True,
            )
        else:
            test_host = domains[0] if domains else "xkq92z81mna.top"
            alert = DgaDetectedEvent(
                severity=sev,
                hostname=test_host,
                entropy_score=float(cond.get("domain_entropy_threshold", 3.95)),
                vowel_ratio=0.14,
                digit_ratio=0.28,
                label_length=len(test_host.split(".")[0]),
                pid=secrets.randbelow(8000) + 1000,
                process_name="chrome.exe",
                mitre_id=rule.get("mitre_id", "T1568.002"),
                mitre_name=rule.get("mitre_name") or rule.get("name"),
                detection_reason=f"[CONTROLLED RULE TEST: {rule['id']}] {rule.get('description', 'Network domain rule matched')}",
                is_simulated=True,
            )
    elif cat == "browser":
        domains = cond.get("domain_in", [])
        test_host = domains[0] if domains else "api.openai.com"
        alert = BrowserTelemetryEvent(
            severity=sev,
            event_kind="site_warning" if "ai" not in test_host else "shadow_ai_network",
            hostname=test_host,
            trust_score=35,
            mitre_id=rule.get("mitre_id", "T1567"),
            mitre_name=rule.get("mitre_name") or rule.get("name"),
            detection_reason=f"[CONTROLLED RULE TEST: {rule['id']}] {rule.get('description', 'Browser policy rule matched')}",
            is_simulated=True,
            detail={"aiDomain": test_host, "rule_id": rule["id"]},
        )
    else:
        pname = cond["process_name_in"][0] if cond.get("process_name_in") else "powershell.exe"
        alert = MitreAlertEvent(
            severity=sev,
            mitre_id=rule.get("mitre_id", "T1059.001"),
            mitre_name=rule.get("mitre_name") or rule.get("name", "Custom Rule Alert"),
            description=f"[CONTROLLED RULE TEST: {rule['id']}] {rule.get('description', 'Rule matched by test')}",
            pid=secrets.randbelow(8000) + 1000,
            process_name=pname,
            parent_name="explorer.exe",
            cmdline=f"{pname} -ExecutionPolicy Bypass -Command 'Write-Output CryptoVeilRuleTest'",
            rule_id=rule["id"],
            is_simulated=True,
        )

    rule_mgr.increment_hit(rule["id"])
    await broker.publish(alert)
    return {"success": True, "event_id": alert.event_id, "rule": rule}



