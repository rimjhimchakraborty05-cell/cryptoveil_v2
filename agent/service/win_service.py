"""
win_service.py — CryptoVeilAgent Windows Service (SCM) & headless runtime entry point.

Runs cleanly under the Windows Service Control Manager via pywin32 with:
  - Automatic startup type
  - No GUI, console window, HTTP server, or TCP socket
  - Clean durable shutdown flushing SQLite and draining EventBroker tasks
  - Console runner (--console) for local verification
"""
from __future__ import annotations

import asyncio
import logging
import signal
import sys
import threading
from pathlib import Path

from ..core.paths import ensure_service_directories, resolve_paths
from ..core.service_runtime import CryptoVeilRuntime


def _configure_logging(log_dir: Path) -> None:
    log_dir.mkdir(parents=True, exist_ok=True)
    log_file = log_dir / "service.log"
    handlers: list[logging.Handler] = [logging.FileHandler(log_file, encoding="utf-8")]
    if sys.stdout and not getattr(sys, "frozen", False):
        handlers.append(logging.StreamHandler(sys.stdout))
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        handlers=handlers,
        force=True,
    )


async def _run_asyncio_runtime(stop_evt: threading.Event, pipe_name: str | None = None) -> None:
    runtime = CryptoVeilRuntime(pipe_name=pipe_name)
    await runtime.start()
    try:
        while not stop_evt.is_set():
            await asyncio.sleep(0.25)
    finally:
        await runtime.stop()


def run_console_service(pipe_name: str | None = None) -> int:
    paths = resolve_paths()
    ensure_service_directories(paths)
    _configure_logging(paths.service_log_dir)

    stop_evt = threading.Event()

    def _sig_handler(*_):
        stop_evt.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, _sig_handler)
        except Exception:
            pass

    try:
        asyncio.run(_run_asyncio_runtime(stop_evt, pipe_name=pipe_name))
    except Exception:
        logging.getLogger("cryptoveil.service").exception("Console service crashed")
        return 1
    return 0


if sys.platform == "win32":
    import servicemanager
    import win32event
    import win32service
    import win32serviceutil

    class CryptoVeilAgentService(win32serviceutil.ServiceFramework):
        _svc_name_ = "CryptoVeilAgent"
        _svc_display_name_ = "CryptoVeil Security Monitoring Service"
        _svc_description_ = (
            "Runs continuous browser-bridge IPC, Windows endpoint sensors, behavioral correlation, "
            "and verifiable forensic evidence logging independently of the desktop window."
        )

        def __init__(self, args):
            win32serviceutil.ServiceFramework.__init__(self, args)
            self._stop_handle = win32event.CreateEvent(None, 0, 0, None)
            self._stop_evt = threading.Event()

        def SvcStop(self):
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
            self._stop_evt.set()
            win32event.SetEvent(self._stop_handle)

        def SvcShutdown(self):
            self.SvcStop()

        def SvcDoRun(self):
            paths = resolve_paths()
            ensure_service_directories(paths)
            _configure_logging(paths.service_log_dir)
            servicemanager.LogMsg(
                servicemanager.EVENTLOG_INFORMATION_TYPE,
                servicemanager.PYS_SERVICE_STARTED,
                (self._svc_name_, ""),
            )
            self.ReportServiceStatus(win32service.SERVICE_RUNNING)
            try:
                asyncio.run(_run_asyncio_runtime(self._stop_evt))
            except Exception as exc:
                logging.getLogger("cryptoveil.service").exception("Service crashed: %s", exc)
                raise
            finally:
                self.ReportServiceStatus(win32service.SERVICE_STOPPED)


def main():
    if "--console" in sys.argv:
        idx = sys.argv.index("--pipe") if "--pipe" in sys.argv else -1
        pname = sys.argv[idx + 1] if idx >= 0 and idx + 1 < len(sys.argv) else None
        sys.exit(run_console_service(pipe_name=pname))
    if sys.platform == "win32":
        if len(sys.argv) == 1:
            servicemanager.Initialize()
            servicemanager.PrepareToHostSingle(CryptoVeilAgentService)
            servicemanager.StartServiceCtrlDispatcher()
        else:
            win32serviceutil.HandleCommandLine(CryptoVeilAgentService)
    else:
        sys.exit(run_console_service())


if __name__ == "__main__":
    main()
