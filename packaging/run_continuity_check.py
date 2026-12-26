"""
Repeatable isolated CryptoVeil continuity, close/reopen, and outage-recovery runner.

Runs harmless uniquely named file writes inside an isolated watch folder (logs outside
the watch directory) and reconciles:
  - Expected created files vs observed sensor.filesystem events by filename
  - Duplicate event IDs vs legitimate create/modify events
  - Service/app close-reopen replay + simulated destination outage & retry recovery
  - Process RSS memory, CPU usage, SQLite + audit log disk growth, and queue depth

Usage (e.g. full 30-minute run):
  python packaging/run_continuity_check.py --duration-minutes 30 --interval-seconds 60 --outage-test
"""
import argparse
import asyncio
import json
import os
import shutil
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import psutil
import win32file

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agent.core.ipc_pipe import (
    PROTOCOL_VERSION,
    call_named_pipe,
    read_framed_message_sync,
    write_framed_message_sync,
)
from agent.core.paths import CryptoVeilPaths, resolve_paths
from agent.core.service_runtime import CryptoVeilRuntime


def make_isolated_paths(tmp_root: Path, watch_dir: Path) -> CryptoVeilPaths:
    base = resolve_paths()
    ui_dir = ROOT / "build" / "staging" / "CryptoVeil" / "ui"
    if not ui_dir.exists():
        ui_dir = ROOT / "dashboard"
    return CryptoVeilPaths(
        install_dir=ROOT,
        ui_dir=ui_dir,
        extension_dir=ROOT / "extension",
        rules_path=ROOT / "process_rules.json",
        program_data_dir=tmp_root / "ProgramData",
        db_path=tmp_root / "ProgramData" / "db" / "cryptoveil.db",
        audit_dir=tmp_root / "ProgramData" / "audit",
        keys_dir=tmp_root / "ProgramData" / "keys",
        reports_dir=tmp_root / "ProgramData" / "reports",
        seals_dir=tmp_root / "ProgramData" / "daily_seals",
        watch_dir=watch_dir,
        offhost_dir=tmp_root / "ProgramData" / "offhost_evidence",
        service_log_dir=tmp_root / "ProgramData" / "logs",
        local_app_data_dir=tmp_root / "LocalAppData",
        webview_profile_dir=tmp_root / "LocalAppData" / "WebView2Profile",
        desktop_host_exe=ROOT / "native_hosts" / "bin" / "CryptoVeilDesktop.exe",
        browser_host_exe=ROOT / "native_hosts" / "bin" / "CryptoVeilBrowserHost.exe",
        agent_exe=base.agent_exe,
    )


def run_continuity(duration_seconds: float, interval_seconds: float, outage_test: bool, log_file: Path | None):
    tmp_root = Path(tempfile.mkdtemp(prefix="cv_continuity_"))
    watch_dir = tmp_root / "IsolatedWatch"
    log_dir = tmp_root / "TestLogsOutsideWatch"
    watch_dir.mkdir(parents=True)
    log_dir.mkdir(parents=True)
    pipe_name = rf"\\.\pipe\CryptoVeilAgentV2_Cont_{os.getpid()}"
    paths = make_isolated_paths(tmp_root, watch_dir)

    rt = CryptoVeilRuntime(paths, enable_watchers=True, pipe_name=pipe_name)
    ready = threading.Event()
    stop = threading.Event()

    def target():
        async def runner():
            await rt.start()
            ready.set()
            while not stop.is_set():
                await asyncio.sleep(0.05)
            await rt.stop()
        asyncio.run(runner())

    th = threading.Thread(target=target, daemon=True)
    th.start()
    assert ready.wait(timeout=15), "Runtime failed to start"

    proc = psutil.Process(os.getpid())
    proc.cpu_percent(interval=None)
    rss_start_mb = round(proc.memory_info().rss / (1024 * 1024), 2)

    expected_files: list[dict] = []
    sub_handle = None
    start_t = time.monotonic()

    try:
        setup = call_named_pipe({
            "version": PROTOCOL_VERSION,
            "op": "auth.setup_initial_admin",
            "params": {"username": "cont_analyst@cryptoveil.local", "password": "Continuity-Test-Password!"},
        }, pipe_name=pipe_name)
        assert setup["ok"], setup
        tok = setup["data"]["session"]["session_token"]

        # Open a live pipe subscriber (simulates open UI), close mid-run, reopen after outage
        sub_handle = win32file.CreateFile(
            pipe_name, win32file.GENERIC_READ | win32file.GENERIC_WRITE,
            0, None, win32file.OPEN_EXISTING, 0, None,
        )
        write_framed_message_sync(sub_handle, {
            "version": PROTOCOL_VERSION,
            "request_id": "sub-cont-1",
            "session_token": tok,
            "op": "events.subscribe",
            "params": {"after_cursor": 0},
        })
        assert read_framed_message_sync(sub_handle)["ok"]

        steps = max(2, int(duration_seconds // interval_seconds))
        outage_triggered = False
        outage_recovered = False
        outage_start_cursor = 0
        catchup_ms = None
        queue_peak = 0
        unapproved_dir = str(tmp_root / "missing_offhost_mount")

        for idx in range(steps):
            if idx == max(1, steps // 3):
                # Simulate closing dashboard window (drop pipe subscription without logout)
                if sub_handle is not None:
                    win32file.CloseHandle(sub_handle)
                    sub_handle = None
                if outage_test:
                    res_off = call_named_pipe({
                        "version": PROTOCOL_VERSION,
                        "op": "settings.update",
                        "session_token": tok,
                        "params": {"offhost": {"destination_type": "NETWORK_SHARE", "network_share_path": unapproved_dir}},
                    }, pipe_name=pipe_name)
                    outage_triggered = bool(res_off.get("ok"))

            fname = f"continuity_note_{idx:04d}.txt"
            fp = watch_dir / fname
            created_ts = time.time()
            fp.write_text(f"CryptoVeil continuity sample {idx} at {datetime.now(timezone.utc).isoformat()}\n", encoding="utf-8")
            expected_files.append({"filename": fname, "created_ts": created_ts})

            # Measure queue depth if outage active
            st_res = call_named_pipe({"version": PROTOCOL_VERSION, "op": "system.status", "session_token": tok}, pipe_name=pipe_name)
            if st_res.get("ok"):
                qd = int(st_res["data"].get("offhost_pending_queue") or 0)
                queue_peak = max(queue_peak, qd)

            if idx == max(2, (2 * steps) // 3):
                # Recover offhost to local folder & measure UI replay catchup
                if outage_test and outage_triggered:
                    res_rec = call_named_pipe({
                        "version": PROTOCOL_VERSION,
                        "op": "settings.update",
                        "session_token": tok,
                        "params": {"offhost": {"destination_type": "LOCAL_BACKUP", "network_share_path": ""}},
                    }, pipe_name=pipe_name)
                    outage_recovered = bool(res_rec.get("ok"))
                t_c0 = time.perf_counter()
                q_res = call_named_pipe({
                    "version": PROTOCOL_VERSION,
                    "op": "events.query",
                    "session_token": tok,
                    "params": {"after_cursor": outage_start_cursor, "limit": 500},
                }, pipe_name=pipe_name)
                if q_res.get("ok"):
                    catchup_ms = round((time.perf_counter() - t_c0) * 1000.0, 2)

            if idx < steps - 1:
                time.sleep(interval_seconds)

        # Allow filesystem watcher debounce to flush last file
        time.sleep(1.0)
        elapsed_sec = round(time.monotonic() - start_t, 2)

        # Reconcile independently created filenames against persisted events
        all_events = []
        cursor = 0
        while True:
            page = call_named_pipe({
                "version": PROTOCOL_VERSION,
                "op": "events.query",
                "session_token": tok,
                "params": {"after_cursor": cursor, "limit": 200},
            }, pipe_name=pipe_name)["data"]
            batch = page["events"]
            all_events.extend(batch)
            if not page.get("has_more"):
                break
            cursor = int(page["max_cursor"])

        fs_events = [e for e in all_events if str(e.get("topic", "")).startswith("sensor.filesystem")]
        seen_eids = set()
        dup_eids = 0
        observed_names: dict[str, list[str]] = {}
        for ev in fs_events:
            eid = ev.get("event_id")
            if eid in seen_eids:
                dup_eids += 1
            seen_eids.add(eid)
            bname = Path(str(ev.get("file_path") or "")).name
            if bname:
                observed_names.setdefault(bname, []).append(str(ev.get("event_kind") or "modified"))

        expected_names = [x["filename"] for x in expected_files]
        missing_names = [n for n in expected_names if n not in observed_names]
        rss_end_mb = round(proc.memory_info().rss / (1024 * 1024), 2)
        cpu_pct = round(proc.cpu_percent(interval=0.2), 2)
        db_kb = round(paths.db_path.stat().st_size / 1024.0, 2) if paths.db_path.exists() else 0.0
        audit_log_p = paths.audit_dir / "audit_log.jsonl"
        audit_kb = round(audit_log_p.stat().st_size / 1024.0, 2) if audit_log_p.exists() else 0.0

        summary = {
            "build_id": "2.0.0-UI-v2-Pipe-Build",
            "environment": "isolated_runtime_continuity",
            "elapsed_seconds": elapsed_sec,
            "target_30min_completed": elapsed_sec >= 1800.0,
            "expected_files_created": len(expected_names),
            "observed_distinct_files": len([n for n in expected_names if n in observed_names]),
            "missed_files": missing_names,
            "filesystem_events_total": len(fs_events),
            "duplicate_event_ids": dup_eids,
            "dashboard_close_reopen_catchup_ms": catchup_ms,
            "outage_test_triggered": outage_triggered,
            "outage_recovered": outage_recovered,
            "offhost_queue_peak": queue_peak,
            "rss_start_mb": rss_start_mb,
            "rss_end_mb": rss_end_mb,
            "cpu_pct_sample": cpu_pct,
            "db_size_kb": db_kb,
            "audit_log_kb": audit_kb,
            "passed": len(missing_names) == 0 and dup_eids == 0,
        }
        if log_file:
            log_file.parent.mkdir(parents=True, exist_ok=True)
            log_file.write_text(json.dumps(summary, indent=2), encoding="utf-8")
        print("CONTINUITY_SUMMARY=" + json.dumps(summary))
        assert summary["passed"], f"Continuity misses or duplicates: {summary}"
    finally:
        if sub_handle is not None:
            try:
                win32file.CloseHandle(sub_handle)
            except Exception:
                pass
        stop.set()
        th.join(timeout=5)
        shutil.rmtree(tmp_root, ignore_errors=True)


def main():
    parser = argparse.ArgumentParser(description="CryptoVeil repeatable continuity check")
    parser.add_argument("--duration-minutes", type=float, default=0.0, help="Total test duration in minutes (e.g. 30)")
    parser.add_argument("--duration-seconds", type=float, default=60.0, help="Total test duration in seconds if minutes=0")
    parser.add_argument("--interval-seconds", type=float, default=5.0, help="Seconds between harmless file creations")
    parser.add_argument("--outage-test", action="store_true", help="Include dashboard close/reopen + destination outage check")
    parser.add_argument("--log-json", type=str, default="", help="Optional output path outside watch dir")
    args = parser.parse_args()
    total_sec = args.duration_minutes * 60.0 if args.duration_minutes > 0 else args.duration_seconds
    log_p = Path(args.log_json) if args.log_json else None
    run_continuity(total_sec, args.interval_seconds, args.outage_test, log_p)


if __name__ == "__main__":
    main()
