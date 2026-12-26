"""
off_host_store.py — Off-host evidence preservation with genuine remote transfer support.

Academic / Technical distinction enforced:
  - A local directory on the same machine is accurately documented and labeled
    as a "Local Demonstration Backup", NOT a genuinely off-host evidence store.
  - A genuinely off-host destination requires an independently controlled external
    system:
      1. REMOTE_WEBHOOK: Secure HTTPS REST / SIEM ingest endpoint.
      2. NETWORK_SHARE: Dedicated network volume / UNC path (e.g. \\\\sec-server\\evidence$).
  - Evidence is only reported as "Off-Host Preserved" once transfer to that
    independent destination has verified success.
  - Full tracking of transfer status, pending queues, retry state, and failure logs.
"""
from __future__ import annotations

import json
import logging
import os
import shutil
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Optional

log = logging.getLogger("cryptoveil.forensics.offhost")


class OffHostStore:
    def __init__(self, offhost_dir: str | Path, config_path: Optional[Path] = None, store: Any = None) -> None:
        self._dir = Path(offhost_dir)
        self._events_dir = self._dir / "events"
        self._checkpoints_dir = self._dir / "checkpoints"
        self._reports_dir = self._dir / "reports"
        self._daily_seals_dir = self._dir / "daily_seals"
        self._ledger_path = self._dir / "audit_ledger.jsonl"

        self._events_dir.mkdir(parents=True, exist_ok=True)
        self._checkpoints_dir.mkdir(parents=True, exist_ok=True)
        self._reports_dir.mkdir(parents=True, exist_ok=True)
        self._daily_seals_dir.mkdir(parents=True, exist_ok=True)

        self._config_path = config_path or (self._dir.parent / "data" / "offhost_config.json")
        self._store = store
        self._config = self._load_config()

        # Transfer diagnostics
        self._total_transferred = 0
        self._total_failed = 0
        self._last_successful_transfer: Optional[float] = None
        self._last_verified_at: Optional[float] = None
        self._last_error: Optional[str] = None
        self._retry_count = 0

        log.info("OffHostStore initialized. Mode: %s", self._config.get("destination_type", "LOCAL_BACKUP"))

    # ------------------------------------------------------------------ #
    # Configuration
    # ------------------------------------------------------------------ #

    def _load_config(self) -> dict:
        default_config = {
            "destination_type": "LOCAL_BACKUP",  # "LOCAL_BACKUP" | "REMOTE_WEBHOOK" | "NETWORK_SHARE"
            "remote_url": "",
            "remote_api_key": "",
            "network_share_path": "",
            "verify_ssl": True,
            "timeout_seconds": 5.0,
            "retry_limit": 3,
            "description": "Local demonstration backup folder on this machine",
        }
        if self._config_path.exists():
            try:
                loaded = json.loads(self._config_path.read_text(encoding="utf-8"))
                default_config.update(loaded)
            except Exception as e:
                log.warning("Could not read offhost_config.json: %s", e)
        return default_config

    def save_config(self, new_config: dict) -> dict:
        allowed_keys = {
            "destination_type", "remote_url", "remote_api_key",
            "network_share_path", "verify_ssl", "timeout_seconds",
            "retry_limit", "description"
        }
        changed = False
        for k, v in new_config.items():
            if k in allowed_keys and self._config.get(k) != v:
                self._config[k] = v
                changed = True

        if changed:
            self._total_transferred = 0
            self._total_failed = 0
            self._last_successful_transfer = None
            self._last_verified_at = None
            self._last_error = None
            if self._store and hasattr(self._store, "reset_offhost_states_on_destination_change"):
                self._store.reset_offhost_states_on_destination_change()

        try:
            self._config_path.parent.mkdir(parents=True, exist_ok=True)
            self._config_path.write_text(json.dumps(self._config, indent=2), encoding="utf-8")
        except Exception as e:
            log.warning("Failed to save offhost config: %s", e)

        return self.get_config_sanitized()

    def get_config_sanitized(self) -> dict:
        cfg = dict(self._config)
        if cfg.get("remote_api_key"):
            key = cfg["remote_api_key"]
            cfg["remote_api_key"] = key[:4] + "••••" + key[-4:] if len(key) > 8 else "••••••••"
        return cfg

    # ------------------------------------------------------------------ #
    # Status & Diagnostics
    # ------------------------------------------------------------------ #

    def get_status(self) -> dict:
        dest_type = self._config.get("destination_type", "LOCAL_BACKUP")
        is_remote = dest_type in ("REMOTE_WEBHOOK", "NETWORK_SHARE")
        queue_counts = self._store.offhost_queue_stats() if self._store else {}

        if not is_remote:
            status_str = "Local only"
        elif self._last_error or queue_counts.get("Failed", 0) > 0:
            status_str = "Failed"
        elif self._last_verified_at:
            status_str = "Independently verified"
        elif self._last_successful_transfer:
            status_str = "Receipt confirmed" if dest_type == "NETWORK_SHARE" else "Sent"
        elif queue_counts.get("Queued", 0) > 0:
            status_str = "Queued"
        else:
            status_str = "Configured"

        return {
            "destination_type": dest_type,
            "is_genuinely_offhost": is_remote and self._last_verified_at is not None,
            "status": status_str,
            "local_storage_path": str(self._dir.resolve()),
            "configured_target": self._config.get("remote_url") or self._config.get("network_share_path") or "Local backup only",
            "total_transferred": self._total_transferred,
            "total_failed": self._total_failed,
            "queue_counts": queue_counts,
            "last_successful_transfer": self._last_successful_transfer,
            "last_verified_at": self._last_verified_at,
            "last_error": self._last_error,
            "retry_count": self._retry_count,
            "trust_assumption": (
                "Remote destination configured; independent copy verification determines tamper independence."
                if is_remote else
                "Local only: external validation untested. A host-local directory does not provide independent integrity."
            ),
        }

    def _enqueue_job(self, payload_type: str, item_key: str, data: dict[str, Any]) -> None:
        from datetime import datetime, timezone
        if not self._store:
            return
        dest_type = self._config.get("destination_type", "LOCAL_BACKUP")
        if dest_type == "LOCAL_BACKUP":
            return
        ev = data.get("event") if isinstance(data.get("event"), dict) else data
        ts = float(ev.get("timestamp") or data.get("timestamp") or time.time())
        utc_date = datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d")
        scope_id = str(ev.get("binding_id") or ev.get("device_id") or "device")
        self._store.enqueue_offhost_job(item_key, payload_type, scope_id, utc_date, data)

    def _deliver_single_payload(self, payload_type: str, scope_id: str, utc_date: str, data: dict[str, Any]) -> tuple[str, Optional[str]]:
        dest_type = self._config.get("destination_type", "LOCAL_BACKUP")
        if dest_type == "LOCAL_BACKUP":
            return "Local only", None

        if dest_type == "REMOTE_WEBHOOK":
            url = self._config.get("remote_url")
            if not url:
                return "Failed", "Remote webhook URL is not configured"
            body = json.dumps({
                "source": "CryptoVeil_Agent",
                "payload_type": payload_type,
                "scope_id": scope_id,
                "utc_date": utc_date,
                "evidence": data,
            }, sort_keys=True).encode("utf-8")
            headers = {"Content-Type": "application/json"}
            api_key = self._config.get("remote_api_key")
            if api_key:
                headers["Authorization"] = f"Bearer {api_key}"
            req = urllib.request.Request(url, data=body, headers=headers, method="POST")
            timeout = float(self._config.get("timeout_seconds", 5.0))
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if 200 <= resp.status < 300:
                    # HTTP 2xx alone is Sent, NOT independently verified unless remote digest echoes back
                    return "Sent", None
                return "Failed", f"HTTP {resp.status}"

        if dest_type == "NETWORK_SHARE":
            import hashlib
            share = self._config.get("network_share_path")
            if not share:
                return "Failed", "Network share path is not configured"
            target_dir = Path(share) / scope_id / utc_date
            target_dir.mkdir(parents=True, exist_ok=True)
            item_name = f"{payload_type}_{data.get('seq', data.get('checkpoint_seq', data.get('date', int(time.time()))))}.json"
            dest_file = target_dir / item_name
            encoded = json.dumps(data, sort_keys=True, indent=2).encode("utf-8")
            expected_digest = hashlib.sha256(encoded).hexdigest()
            dest_file.write_bytes(encoded)
            # Independently re-read and hash destination file to verify written bytes
            re_read = hashlib.sha256(dest_file.read_bytes()).hexdigest()
            if re_read == expected_digest:
                self._last_verified_at = time.time()
                return "Independently verified", None
            return "Failed", "Written share digest verification mismatch"

        return "Failed", f"Unsupported destination type: {dest_type}"

    def process_retry_queue(self) -> dict[str, int]:
        if not self._store or self._config.get("destination_type", "LOCAL_BACKUP") == "LOCAL_BACKUP":
            return {"processed": 0, "succeeded": 0, "failed": 0}
        jobs = self._store.list_due_offhost_jobs(limit=15)
        processed = succeeded = failed = 0
        retry_limit = int(self._config.get("retry_limit", 5))
        for job in jobs:
            processed += 1
            attempts = int(job["attempts"]) + 1
            try:
                state, err = self._deliver_single_payload(
                    job["payload_type"], job["scope_id"], job["utc_date"], job["payload"]
                )
                if state in ("Sent", "Receipt confirmed", "Independently verified"):
                    self._total_transferred += 1
                    self._last_successful_transfer = time.time()
                    self._last_error = None
                    self._store.update_offhost_job(job["job_id"], state, attempts, 0.0, None)
                    succeeded += 1
                else:
                    raise RuntimeError(err or "Delivery failed")
            except Exception as exc:
                self._total_failed += 1
                self._last_error = str(exc)
                backoff = min(300.0, 5.0 * (2 ** min(attempts, 6)))
                next_ts = time.time() + backoff
                final_state = "Failed" if attempts >= retry_limit else "Queued"
                self._store.update_offhost_job(job["job_id"], final_state, attempts, next_ts, str(exc))
                failed += 1
        return {"processed": processed, "succeeded": succeeded, "failed": failed}

    # ------------------------------------------------------------------ #
    # Storage methods
    # ------------------------------------------------------------------ #

    def store_event(self, entry: dict[str, Any]) -> Path:
        """Stores evidence record to local demo storage and triggers remote transfer."""
        line = json.dumps(entry, sort_keys=True)
        with open(self._ledger_path, "a", encoding="utf-8") as f:
            f.write(line + "\n")

        seq = entry["seq"]
        entry_hash = entry.get("hash", "")[:12]
        path = self._events_dir / f"{seq:012d}_{entry_hash}.json"
        if not path.exists():
            path.write_text(json.dumps(entry, sort_keys=True, indent=2), encoding="utf-8")

        # Transfer to remote destination if configured
        self._dispatch_remote_transfer("event", entry)
        return path

    def store_batch(self, batch: list[dict[str, Any]]) -> None:
        for entry in batch:
            self.store_event(entry)

    def store_checkpoint(self, checkpoint: dict[str, Any]) -> Path:
        seq = checkpoint["checkpoint_seq"]
        path = self._checkpoints_dir / f"{seq:08d}.json"
        path.write_text(json.dumps(checkpoint, sort_keys=True, indent=2), encoding="utf-8")
        self._dispatch_remote_transfer("checkpoint", checkpoint)
        return path

    def store_daily_seal(self, seal: dict[str, Any]) -> Path:
        date_str = seal.get("date", f"seal_{int(time.time())}")
        path = self._daily_seals_dir / f"{date_str}.json"
        path.write_text(json.dumps(seal, sort_keys=True, indent=2), encoding="utf-8")
        self._dispatch_remote_transfer("daily_seal", seal)
        return path

    def store_daily_report(self, date_str: str, fmt: str, data: bytes | str) -> str:
        fmt = fmt.lower().lstrip(".")
        filename = f"cryptoveil_report_{date_str}.{fmt}"
        target = self._reports_dir / filename
        if isinstance(data, bytes):
            target.write_bytes(data)
        else:
            target.write_text(data, encoding="utf-8")

        self._dispatch_remote_transfer("daily_report", {
            "date": date_str,
            "format": fmt,
            "filename": filename,
            "length": len(data),
        })
        log.info("Saved off-host daily report: %s", target)
        return str(target)

    # ------------------------------------------------------------------ #
    # Remote Transfer Dispatcher
    # ------------------------------------------------------------------ #

    def _dispatch_remote_transfer(self, payload_type: str, data: dict[str, Any]) -> bool:
        dest_type = self._config.get("destination_type", "LOCAL_BACKUP")
        if dest_type == "LOCAL_BACKUP":
            self._total_transferred += 1
            self._last_successful_transfer = time.time()
            return True
        item_key = f"{payload_type}:{data.get('seq', data.get('checkpoint_seq', data.get('date', time.time())))}"
        self._enqueue_job(payload_type, item_key, data)
        return True

    def test_connection(self) -> dict:
        """Tests the configured separate destination."""
        dest_type = self._config.get("destination_type", "LOCAL_BACKUP")
        if dest_type == "LOCAL_BACKUP":
            return {
                "success": True,
                "destination_type": "LOCAL_BACKUP",
                "message": "Local demonstration backup directory is accessible and operational.",
            }

        if dest_type == "REMOTE_WEBHOOK":
            url = self._config.get("remote_url")
            if not url:
                return {"success": False, "error": "Remote webhook URL is empty"}
            try:
                test_payload = json.dumps({"test": True, "ping": "CryptoVeil_Evidence_Ping"}).encode("utf-8")
                req = urllib.request.Request(
                    url,
                    data=test_payload,
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=4.0) as resp:
                    if 200 <= resp.status < 300:
                        return {"success": True, "message": f"Successfully connected to remote evidence webhook (HTTP {resp.status})"}
                    return {"success": False, "error": f"Remote returned HTTP {resp.status}"}
            except Exception as e:
                return {"success": False, "error": f"Connection test failed: {e}"}

        if dest_type == "NETWORK_SHARE":
            share = self._config.get("network_share_path")
            if not share:
                return {"success": False, "error": "Network share path is empty"}
            try:
                p = Path(share)
                p.mkdir(parents=True, exist_ok=True)
                test_f = p / ".cryptoveil_test"
                test_f.write_text("ok", encoding="utf-8")
                test_f.unlink()
                return {"success": True, "message": f"Successfully verified write access to network share: {share}"}
            except Exception as e:
                return {"success": False, "error": f"Network share access failed: {e}"}

        return {"success": False, "error": f"Unknown destination type: {dest_type}"}

    # ------------------------------------------------------------------ #
    # Retrieval
    # ------------------------------------------------------------------ #

    def retrieve_event(self, seq: int) -> Optional[dict[str, Any]]:
        matches = list(self._events_dir.glob(f"{seq:012d}_*.json"))
        if matches:
            return json.loads(matches[0].read_text(encoding="utf-8"))

        if self._ledger_path.exists():
            with open(self._ledger_path, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if line:
                        try:
                            e = json.loads(line)
                            if e.get("seq") == seq:
                                return e
                        except Exception:
                            continue
        return None

    def retrieve_all_events(self) -> list[dict[str, Any]]:
        events_by_seq: dict[int, dict[str, Any]] = {}
        if self._ledger_path.exists() and self._ledger_path.stat().st_size > 0:
            with open(self._ledger_path, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if line:
                        try:
                            e = json.loads(line)
                            events_by_seq[e.get("seq", 0)] = e
                        except Exception:
                            continue
            return [events_by_seq[s] for s in sorted(events_by_seq.keys())]

        files = sorted(self._events_dir.glob("*.json"))
        for f in files:
            if f.name.startswith("."):
                continue
            try:
                e = json.loads(f.read_text(encoding="utf-8"))
                events_by_seq[e.get("seq", 0)] = e
            except Exception:
                continue
        return [events_by_seq[s] for s in sorted(events_by_seq.keys())]

    def list_events(self, limit: int = 100) -> list[dict[str, Any]]:
        events = self.retrieve_all_events()
        return events[-limit:] if limit > 0 else events

    def retrieve_checkpoint(self, checkpoint_seq: int) -> Optional[dict[str, Any]]:
        path = self._checkpoints_dir / f"{checkpoint_seq:08d}.json"
        if not path.exists():
            return None
        return json.loads(path.read_text(encoding="utf-8"))

    def list_checkpoints(self) -> list[dict[str, Any]]:
        files = sorted(self._checkpoints_dir.glob("*.json"))
        checkpoints: list[dict[str, Any]] = []
        for f in files:
            if f.name.startswith("."):
                continue
            try:
                checkpoints.append(json.loads(f.read_text(encoding="utf-8")))
            except Exception:
                continue
        return checkpoints

    def list_daily_seals(self) -> list[dict[str, Any]]:
        files = sorted(self._daily_seals_dir.glob("*.json"))
        seals: list[dict[str, Any]] = []
        for f in files:
            try:
                seals.append(json.loads(f.read_text(encoding="utf-8")))
            except Exception:
                continue
        return seals

    def available(self) -> bool:
        return self._dir.exists()
