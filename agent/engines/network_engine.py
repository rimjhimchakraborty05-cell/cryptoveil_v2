"""
network_engine.py — Connection telemetry, C2 beacon detection, DGA classifier.

Polls active outbound connections via psutil at a fixed interval (metadata
only — no deep packet inspection, per README's documented limitations). For
every established connection:

  1. Publishes a NetworkConnectionEvent (raw telemetry).
  2. Tracks per-(pid, remote_addr, remote_port) contact timestamps to detect
     C2 beaconing: regular, low-jitter check-ins are flagged via the
     coefficient of variation (stdev / mean) of inter-contact intervals.
  3. Resolves the remote address via reverse DNS (best-effort, on an
     already-established connection — pre-connection DNS interception would
     need a local resolver hook, out of scope here) and scores the hostname
     label for DGA (Domain Generation Algorithm) characteristics: high
     entropy, low vowel ratio, unusual digit ratio, long random-looking
     labels.
"""
from __future__ import annotations

import asyncio
import ctypes
import ipaddress
import logging
import math
import platform
import socket
import statistics
import sys
import time
from collections import defaultdict, deque
from typing import Any, Deque, Optional

import psutil

from ..bus.event_bus import EventBroker
from ..bus.events import (
    C2BeaconEvent,
    DgaDetectedEvent,
    NetworkConnectionEvent,
)

log = logging.getLogger("cryptoveil.engines.network")

POLL_INTERVAL = 3.0
MIN_BEACON_SAMPLES = 5
MAX_COV_FOR_BEACON = 0.15  # low variance in interval == regular beaconing
DGA_ENTROPY_THRESHOLD = 3.6
VOWELS = set("aeiou")

WHITELIST_DOMAINS = {
    "localhost", "local", "lan", "home", "internal",
    "google.com", "googleapis.com", "gstatic.com", "microsoft.com",
    "windowsupdate.com", "azure.com", "aws.amazon.com", "cloudflare.com",
    "github.com", "githubusercontent.com", "akamaitechnologies.com",
    "akamai.net", "fastly.net", "1e100.net", "apple.com", "icloud.com"
}


def _is_private_or_local(addr: str) -> bool:
    if not addr or addr in ("127.0.0.1", "::1", "localhost", "0.0.0.0"):
        return True
    try:
        ip = ipaddress.ip_address(addr)
        return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast
    except ValueError:
        return False


def _label_entropy(label: str) -> float:
    if not label:
        return 0.0
    freq: dict[str, int] = {}
    for c in label:
        freq[c] = freq.get(c, 0) + 1
    n = len(label)
    return -sum((count / n) * math.log2(count / n) for count in freq.values())


def _dga_score(hostname: str) -> tuple[float, float, float, int]:
    label = hostname.split(".")[0].lower()
    entropy = _label_entropy(label)
    vowel_ratio = sum(1 for c in label if c in VOWELS) / max(len(label), 1)
    digit_ratio = sum(1 for c in label if c.isdigit()) / max(len(label), 1)
    return entropy, vowel_ratio, digit_ratio, len(label)


class NetworkEngine:
    def __init__(self, broker: EventBroker, poll_interval: float = POLL_INTERVAL) -> None:
        self._broker = broker
        self._interval = poll_interval
        self._task: Optional[asyncio.Task] = None
        self._running = False
        self._contact_history: dict[tuple, Deque[float]] = defaultdict(lambda: deque(maxlen=20))
        self._dns_cache: dict[str, Optional[str]] = {}
        self._beacon_alerted: set[tuple] = set()
        self._seen_conns: set[tuple] = set()
        self._dga_alerted: set[str] = set()
        self.last_heartbeat: Optional[float] = None
        self.last_observation: Optional[float] = None
        self.last_successful_scan: Optional[float] = None
        self.dropped_events: int = 0
        self.error_count: int = 0
        self.consecutive_failures: int = 0
        self.last_error: Optional[str] = None
        self.last_error_details: Optional[dict[str, Any]] = None
        self._last_logged_error_key: Optional[str] = None
        self._degraded_families: list[str] = []
        self.permission_limits: str = "Metadata polling only (no DPI); ephemeral connections shorter than poll interval may be missed."

    @staticmethod
    def _probe_windows_tcp_error() -> dict[str, Any]:
        """Lightweight read-only diagnostic when psutil TCP table enumeration fails."""
        arch = platform.machine() or ("AMD64" if sys.maxsize > 2**32 else "x86")
        info: dict[str, Any] = {
            "dependency_version": f"psutil {getattr(psutil, '__version__', 'unknown')}",
            "architecture": arch,
            "os_error_code": None,
            "os_error_name": None,
            "af_inet_rc": None,
            "af_inet6_rc": None,
            "sensor_privileges": "Standard / restricted process token",
        }
        if sys.platform != "win32":
            return info
        try:
            iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)
            for label, af in (("af_inet_rc", 2), ("af_inet6_rc", 23)):
                sz = ctypes.c_ulong(0)
                rc = int(iphlpapi.GetExtendedTcpTable(None, ctypes.byref(sz), False, af, 5, 0))
                info[label] = rc
            primary_rc = info["af_inet_rc"] if info["af_inet_rc"] is not None else info["af_inet6_rc"]
            info["os_error_code"] = primary_rc
            if primary_rc == 5:
                info["os_error_name"] = "ERROR_ACCESS_DENIED"
        except Exception:
            pass
        try:
            import win32api
            import win32security
            tok = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32security.TOKEN_QUERY)
            try:
                is_app = bool(win32security.GetTokenInformation(tok, 29))
                if is_app:
                    info["sensor_privileges"] = "AppContainer restricted token"
            except Exception:
                pass
            try:
                groups = win32security.GetTokenInformation(tok, win32security.TokenGroups)
                admin_sid = win32security.CreateWellKnownSid(win32security.WinBuiltinAdministratorsSid)
                if any(g[0] == admin_sid and (g[1] & 0x4) for g in groups):
                    info["sensor_privileges"] = "Elevated Administrators group active"
            except Exception:
                pass
        except Exception:
            pass
        return info

    def start(self) -> None:
        self._running = True
        self._task = asyncio.create_task(self._run())
        log.info("NetworkEngine started (interval=%.1fs)", self._interval)

    async def stop(self) -> None:
        self._running = False
        if self._task:
            self._task.cancel()

    def get_health(self) -> dict:
        if not self._running:
            status = "STOPPED"
        elif self.consecutive_failures > 0 and self.last_successful_scan is None:
            status = "UNAVAILABLE"
        elif self.consecutive_failures > 0 or self._degraded_families:
            status = "DEGRADED"
        elif self.last_observation:
            status = "ACTIVE"
        else:
            status = "QUIET_HEALTHY"

        recovery_guidance = None
        if status in ("UNAVAILABLE", "DEGRADED"):
            recovery_guidance = (
                "OS denied TCP/UDP table enumeration (iphlpapi GetExtendedTcpTable). "
                "Verify the CryptoVeilAgent Windows Service runs outside restricted sandboxes with standard IP Helper API access; "
                "other endpoint sensors remain active."
            )

        return {
            "sensor": "NetworkEngine",
            "status": status,
            "poll_interval": self._interval,
            "last_heartbeat": round(self.last_heartbeat, 2) if self.last_heartbeat else None,
            "last_event_time": round(self.last_observation, 2) if self.last_observation else None,
            "last_successful_scan": round(self.last_successful_scan, 2) if self.last_successful_scan else None,
            "active_tracked_destinations": len(self._contact_history),
            "beacon_alerts_count": len(self._beacon_alerted),
            "dga_alerts_count": len(self._dga_alerted),
            "dropped_events": self.dropped_events,
            "error_count": self.error_count,
            "consecutive_failures": self.consecutive_failures,
            "last_error": self.last_error,
            "error_details": self.last_error_details,
            "degraded_families": list(self._degraded_families),
            "recovery_guidance": recovery_guidance,
            "permission_limits": self.permission_limits,
        }

    async def _run(self) -> None:
        while self._running:
            try:
                await self._poll_once()
            except Exception as e:
                self.error_count += 1
                self.consecutive_failures += 1
                self.last_error = f"{type(e).__name__}: {e}"
                log.exception("NetworkEngine poll failed")
            await asyncio.sleep(self._interval)

    async def _poll_once(self) -> None:
        loop = asyncio.get_event_loop()
        self.last_heartbeat = time.time()
        conns = []
        degraded: list[str] = []
        try:
            conns = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, PermissionError, RuntimeError, OSError) as exc_inet:
            # Try individual address families so one denied family does not block supported telemetry
            any_ok = False
            for fam in ("tcp4", "tcp6"):
                try:
                    conns.extend(psutil.net_connections(kind=fam))
                    any_ok = True
                except (psutil.AccessDenied, PermissionError, RuntimeError, OSError) as exc_fam:
                    degraded.append(f"{fam}: {type(exc_fam).__name__}")

            if not any_ok:
                self.error_count += 1
                self.consecutive_failures += 1
                self._degraded_families = ["tcp4", "tcp6"]
                diag = self._probe_windows_tcp_error()
                diag["exception_type"] = type(exc_inet).__name__
                diag["address_families"] = ["AF_INET", "AF_INET6"]
                self.last_error_details = diag
                self.last_error = (
                    f"{type(exc_inet).__name__}: {exc_inet} "
                    f"(win_rc={diag.get('os_error_code')} {diag.get('os_error_name') or ''})".strip()
                )
                err_key = f"{type(exc_inet).__name__}:{diag.get('os_error_code')}"
                if self._last_logged_error_key != err_key:
                    self._last_logged_error_key = err_key
                    log.warning(
                        "NetworkEngine degraded/unavailable: %s [arch=%s %s priv=%s]",
                        self.last_error,
                        diag.get("architecture"),
                        diag.get("dependency_version"),
                        diag.get("sensor_privileges"),
                    )
                return

        self._degraded_families = degraded
        self.consecutive_failures = 0
        self.last_successful_scan = time.time()
        if not degraded:
            self.last_error = None
            self.last_error_details = None
            self._last_logged_error_key = None
        else:
            self.last_error = f"Partial address family coverage degraded ({', '.join(degraded)})"

        now = loop.time()
        current_conns: set[tuple] = set()
        for c in conns:
            if c.status != psutil.CONN_ESTABLISHED or not c.raddr:
                continue

            pid = c.pid or 0
            try:
                pname = psutil.Process(pid).name() if pid else "unknown"
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pname = "unknown"

            remote_addr, remote_port = c.raddr.ip, c.raddr.port
            local_addr, local_port = (c.laddr.ip, c.laddr.port) if c.laddr else ("", 0)

            conn_key = (pid, local_addr, local_port, remote_addr, remote_port)
            current_conns.add(conn_key)

            # Only process NEW connection events to avoid repeated polling false positives
            if conn_key not in self._seen_conns:
                await self.record_connection(
                    pid=pid,
                    pname=pname,
                    local_addr=local_addr,
                    local_port=local_port,
                    remote_addr=remote_addr,
                    remote_port=remote_port,
                    status=c.status,
                    timestamp=now,
                )

        self._seen_conns = current_conns

    async def record_connection(
        self,
        pid: int,
        pname: str,
        local_addr: str,
        local_port: int,
        remote_addr: str,
        remote_port: int,
        status: str = "ESTABLISHED",
        timestamp: Optional[float] = None,
    ) -> None:
        """Record and analyze a discrete connection event."""
        now = timestamp if timestamp is not None else asyncio.get_event_loop().time()
        self.last_observation = time.time()

        await self._broker.publish(
            NetworkConnectionEvent(
                pid=pid,
                process_name=pname,
                local_addr=local_addr,
                local_port=local_port,
                remote_addr=remote_addr,
                remote_port=remote_port,
                status=status,
            )
        )

        if not _is_private_or_local(remote_addr):
            key = (pid, remote_addr, remote_port)
            history = self._contact_history[key]
            history.append(now)
            await self._check_beacon(key, pid, pname, remote_addr, remote_port, history)
            await self._check_dga(remote_addr, pid, pname)

    async def _check_beacon(self, key, pid, pname, remote_addr, remote_port, history: Deque[float]) -> None:
        if len(history) < MIN_BEACON_SAMPLES or key in self._beacon_alerted:
            return
        samples = list(history)
        intervals = [b - a for a, b in zip(samples, samples[1:])]
        if len(intervals) < MIN_BEACON_SAMPLES - 1:
            return
        mean_interval = statistics.mean(intervals)
        # Discard rapid bursts (< 1.0s interval) from regular periodic beaconing
        if mean_interval < 1.0:
            return
        cov = statistics.pstdev(intervals) / mean_interval
        if cov <= MAX_COV_FOR_BEACON:
            self._beacon_alerted.add(key)
            await self._broker.publish(
                C2BeaconEvent(
                    pid=pid,
                    process_name=pname,
                    remote_addr=remote_addr,
                    remote_port=remote_port,
                    beacon_count=len(history),
                    avg_interval_seconds=round(mean_interval, 2),
                    coefficient_of_variation=round(cov, 4),
                )
            )
            log.warning(
                "C2 beacon suspected: %s:%s from pid=%s cov=%.3f", remote_addr, remote_port, pid, cov
            )

    async def _check_dga(self, remote_addr: str, pid: int, pname: str) -> None:
        if remote_addr in self._dns_cache:
            hostname = self._dns_cache[remote_addr]
        else:
            hostname = await self._reverse_dns(remote_addr)
            self._dns_cache[remote_addr] = hostname

        if not hostname or hostname in self._dga_alerted:
            return

        # Exclude raw IP returns
        try:
            ipaddress.ip_address(hostname)
            return
        except ValueError:
            pass

        local_host = socket.gethostname().lower()
        if hostname.lower() == local_host:
            return

        # Check domain whitelists
        host_lower = hostname.lower()
        if any(host_lower == d or host_lower.endswith("." + d) for d in WHITELIST_DOMAINS):
            return

        entropy, vowel_ratio, digit_ratio, label_len = _dga_score(hostname)
        if entropy >= DGA_ENTROPY_THRESHOLD and label_len >= 8 and vowel_ratio < 0.3:
            self._dga_alerted.add(hostname)
            await self._broker.publish(
                DgaDetectedEvent(
                    hostname=hostname,
                    entropy_score=round(entropy, 3),
                    vowel_ratio=round(vowel_ratio, 3),
                    digit_ratio=round(digit_ratio, 3),
                    label_length=label_len,
                    pid=pid,
                    process_name=pname,
                )
            )
            log.warning("DGA-like hostname detected: %s (entropy=%.2f)", hostname, entropy)

    @staticmethod
    async def _reverse_dns(ip: str) -> Optional[str]:
        loop = asyncio.get_event_loop()
        try:
            return await loop.run_in_executor(None, lambda: socket.gethostbyaddr(ip)[0])
        except (socket.herror, socket.gaierror, OSError, RuntimeError):
            return None
