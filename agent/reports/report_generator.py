"""
report_generator.py — Aggregates a day's events into a Daily SOC Report.

Reads directly from the AuditLogger's on-disk hash chain (audit_log.jsonl) so
the report is generated from exactly the same evidence the forensic layer
verifies — the Executive Summary and the Forensic Integrity section of the
report are two views of the same data, not two separate code paths that
could silently drift apart.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any

from ..forensics.audit_logger import AuditLogger

SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]


def _day_bounds_utc(date_str: str) -> tuple[float, float]:
    day = datetime.strptime(date_str, "%Y-%m-%d").replace(tzinfo=timezone.utc)
    return day.timestamp(), (day + timedelta(days=1)).timestamp()


def generate_report(
    audit_logger: AuditLogger,
    date_str: str,
    binding_id: Optional[str] = None,
    include_device: bool = True,
    store: Any = None,
    generation_mode: str = "manual",
) -> dict[str, Any]:
    start_ts, end_ts = _day_bounds_utc(date_str)
    log_path = audit_logger._log_path  # same file the forensic layer verifies

    seen_ids: set[str] = set()
    events: list[dict] = []
    validation_events: list[dict] = []
    if log_path.exists():
        with open(log_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                entry = json.loads(line)
                ev = entry["event"]
                ts = float(ev.get("timestamp", 0) or 0)
                if not (start_ts <= ts < end_ts):
                    continue
                topic = ev.get("event_type") or ev.get("topic") or ""
                if topic.startswith("browser."):
                    if not binding_id or ev.get("binding_id") != binding_id:
                        continue
                elif not include_device:
                    continue
                ev_id = str(ev.get("event_id") or entry.get("seq"))
                if ev_id in seen_ids:
                    continue
                seen_ids.add(ev_id)
                if ev.get("is_simulated") or ev.get("origin") == "validation":
                    validation_events.append(ev)
                else:
                    events.append(ev)

    counts = {s: 0 for s in SEVERITY_ORDER}
    for ev in events:
        sev = str(ev.get("severity", "info")).lower()
        counts[sev] = counts.get(sev, 0) + 1

    threats_detected = sum(
        1 for ev in events
        if str(ev.get("topic", "")).startswith("engine.") or ev.get("topic") == "sensor.clipboard.swap"
    )
    # site_warning is an alert/indicator, NEVER a block! Count only explicitly confirmed block outcomes.
    threats_blocked = sum(
        1 for ev in events
        if ev.get("topic") == "browser.telemetry"
        and ev.get("event_kind") == "blocked_confirmed"
        and bool(ev.get("detail", {}).get("confirmed", False))
    )

    browser_events = [ev for ev in events if str(ev.get("topic", "")).startswith("browser.")]
    sites_analyzed = {ev.get("hostname") for ev in browser_events if ev.get("hostname")}
    suspicious_sites = {
        ev.get("hostname") for ev in browser_events
        if ev.get("event_kind") == "site_warning" and ev.get("hostname")
    }
    shadow_ai_events = [
        ev for ev in browser_events
        if ev.get("event_kind") in ("shadow_ai_network", "shadow_ai_iframe", "shadow_ai")
    ]
    obfuscation_events = [
        ev for ev in browser_events
        if ev.get("event_kind") in ("obfuscation_triggered", "obfuscation")
    ]
    masking_events = [
        ev for ev in browser_events
        if ev.get("event_kind") in ("masking_activated", "masking")
    ]
    cookie_events = [ev for ev in browser_events if ev.get("event_kind") == "cookie_audit"]
    distinct_cookie_domains = {
        (ev.get("hostname") or ev.get("detail", {}).get("domain"))
        for ev in cookie_events
        if (ev.get("hostname") or ev.get("detail", {}).get("domain"))
    }
    # Distinct affected cookies per latest snapshot of each domain (do NOT add snapshot totals across repeated visits)
    latest_cookie_by_dom: dict[str, dict] = {}
    for ev in cookie_events:
        dom = ev.get("hostname") or ev.get("detail", {}).get("domain") or ""
        if dom:
            latest_cookie_by_dom[dom] = ev.get("detail") or ev
    cookies_needing_review = sum(
        int(c.get("needs_review_count") or 0)
        for c in latest_cookie_by_dom.values()
        if isinstance(c.get("needs_review_count"), int)
    )

    clipboard_hijacks = [ev for ev in events if ev.get("topic") == "sensor.clipboard.swap"]
    entropy_bursts = [
        ev for ev in events
        if ev.get("topic") == "sensor.filesystem.entropy" and ev.get("burst_triggered")
    ]
    anti_forensic_events = [ev for ev in events if ev.get("topic") == "engine.antiforensic.detected"]
    c2_events = [ev for ev in events if ev.get("topic") == "engine.network.c2"]
    dga_events = [ev for ev in events if ev.get("topic") == "engine.network.dga"]
    network_anomalies = c2_events + dga_events

    mitre_events = [ev for ev in events if ev.get("topic") == "engine.mitre.alert"]
    mitre_techniques = [
        {
            "technique_id": ev.get("mitre_id"),
            "technique_name": ev.get("mitre_name"),
            "detection_time": datetime.fromtimestamp(
                ev.get("timestamp", 0), tz=timezone.utc
            ).isoformat(),
            "source": ev.get("source"),
            "severity": ev.get("severity"),
            "evidence_id": ev.get("event_id"),
        }
        for ev in mitre_events
    ]

    checkpoints_today = [
        cp for cp in audit_logger._checkpoints if start_ts <= cp["timestamp"] < end_ts
    ]

    deep_integrity = audit_logger.verify_evidence_integrity()
    offhost_status = audit_logger._off_host.get_status()

    if len(events) == 0:
        overall_status = "NO_EVENTS_FOR_DATE"
    elif not deep_integrity["verified"]:
        overall_status = "VERIFICATION_FAILED"
    elif counts["critical"] > 0:
        overall_status = "CRITICAL_ALERTS"
    elif counts["high"] > 0:
        overall_status = "ELEVATED"
    else:
        overall_status = "NORMAL / VERIFIED"

    # Format browser evidences safely without raw user_email
    browser_evidences_detailed = []
    for ev in browser_events:
        browser_evidences_detailed.append({
            "timestamp": datetime.fromtimestamp(ev.get("timestamp", 0), tz=timezone.utc).strftime("%H:%M:%S UTC"),
            "event_kind": ev.get("event_kind") or ev.get("type", "unknown"),
            "hostname": ev.get("hostname") or ev.get("detail", {}).get("aiDomain") or "unknown",
            "trust_score": ev.get("trust_score", "N/A"),
            "browser_name": ev.get("browser_name") or "Chromium",
            "event_id": ev.get("event_id", ""),
        })

    merkle_roots_today = [
        {
            "checkpoint_seq": cp["checkpoint_seq"],
            "merkle_root": cp["merkle_root"],
            "events_included": cp["events_included"],
            "timestamp": datetime.fromtimestamp(cp.get("timestamp", 0), tz=timezone.utc).strftime("%H:%M:%S UTC"),
            "signature": cp["signature"][:20] + "…",
        }
        for cp in checkpoints_today
    ]

    sync_checkup = audit_logger.get_synchronous_hash_checkup(date_str)

    coverage_gaps = []
    if not binding_id:
        coverage_gaps.append("Browser telemetry excluded: no active verified browser pairing for this scope.")
    if not include_device:
        coverage_gaps.append("Workstation endpoint telemetry excluded: user lacks explicit device evidence authorization.")
    if not offhost_status.get("is_genuinely_offhost"):
        coverage_gaps.append(f"Off-host evidence status: {offhost_status.get('status')} (not independently verified remotely).")

    decisions_by_status: dict[str, int] = {}
    decision_records: list[dict[str, Any]] = []
    if store is not None:
        try:
            for ann in store.list_annotations(binding_id=binding_id, include_device=include_device):
                st = str(ann.get("status") or "New")
                decisions_by_status[st] = decisions_by_status.get(st, 0) + 1
                notes_list = ann.get("notes") or []
                latest_note = str(notes_list[-1].get("text") or "") if notes_list else ""
                decision_records.append({
                    "case_id": ann.get("case_id", ""),
                    "scope_type": ann.get("scope_type", ""),
                    "status": st,
                    "notes_count": len(notes_list),
                    "latest_note": latest_note[:160],
                    "updated_at": datetime.fromtimestamp(float(ann.get("updated_at") or 0), tz=timezone.utc).isoformat() if ann.get("updated_at") else "",
                })
        except Exception:
            pass

    generated_iso = datetime.now(timezone.utc).isoformat()
    return {
        "date": date_str,
        "generated_at": generated_iso,
        "data_cutoff": generated_iso,
        "generation_mode": generation_mode,
        "scope": {
            "binding_id": binding_id,
            "device_authorized": include_device,
            "coverage_gaps": coverage_gaps,
        },
        "validation_summary": {
            "count": len(validation_events),
            "excluded_from_production_totals": True,
        },
        "analyst_decisions": {
            "total": len(decision_records),
            "by_status": decisions_by_status,
            "decisions": decision_records,
        },
        "synchronous_hash_checkup": sync_checkup,
        "executive_summary": {
            "overall_status": overall_status,
            "total_events": len(events),
            "critical_events": counts["critical"],
            "high_events": counts["high"],
            "medium_events": counts["medium"],
            "low_events": counts["low"],
            "info_events": counts["info"],
            "threats_detected": threats_detected,
            "threats_blocked": threats_blocked,
            "protection_actions": len(obfuscation_events) + len(masking_events) + threats_blocked,
        },
        "browser_security": {
            "sites_analyzed": len(sites_analyzed),
            "suspicious_sites": len(suspicious_sites),
            "blocked_pages": threats_blocked,
            "sensitive_field_obfuscation_events": len(obfuscation_events),
            "sensitive_field_masking_events": len(masking_events),
            "shadow_ai_detections": len(shadow_ai_events),
            "cookie_audits_count": len(cookie_events),
            "cookie_domains_assessed": len(distinct_cookie_domains),
            "distinct_cookies_needing_review": cookies_needing_review,
            "total_browser_events": len(browser_events),
        },
        "browser_evidences": browser_evidences_detailed,
        "endpoint_security": {
            "suspicious_processes": len(mitre_events),
            "clipboard_hijack_attempts": len(clipboard_hijacks),
            "file_ransomware_anomalies": len(entropy_bursts),
            "anti_forensic_activity": len(anti_forensic_events),
            "network_anomalies": len(network_anomalies),
            "c2_beacon_detections": len(c2_events),
            "dga_detections": len(dga_events),
        },
        "mitre_attack": mitre_techniques,
        "merkle_checkpoints": merkle_roots_today,
        "forensic_integrity": {
            "total_evidence_events": deep_integrity["total_local_events"],
            "events_this_report": len(events),
            "hash_chain_verified": deep_integrity["verified"],
            "overall_forensic_status": deep_integrity["overall_status"],
            "merkle_checkpoints_sealed": len(checkpoints_today),
            "digital_signatures_verified": deep_integrity.get("signature_verified"),
            "off_host_transfer_status": offhost_status.get("status"),
            "off_host_evidence_verified": offhost_status.get("is_genuinely_offhost"),
            "integrity_violations": len(deep_integrity["chain_violations"]),
            "tampered_count": deep_integrity["tampered_count"],
            "tampered_records": deep_integrity["tampered_records"],
        },
    }
