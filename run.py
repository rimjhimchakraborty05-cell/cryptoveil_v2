"""
run.py — Developer launcher for CryptoVeil v2 headless service + native desktop companion (zero HTTP/TCP).
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from agent.service.win_service import run_console_service


def main() -> int:
    if "--service-only" in sys.argv:
        return run_console_service()

    root = Path(__file__).resolve().parent
    desktop_candidates = [
        root / "build" / "staging" / "CryptoVeil" / "CryptoVeilDesktop.exe",
        root / "native_hosts" / "bin" / "CryptoVeilDesktop.exe",
    ]
    desktop_exe = next((p for p in desktop_candidates if p.exists()), None)
    if desktop_exe:
        subprocess.Popen([str(desktop_exe)], cwd=str(desktop_exe.parent))
    return run_console_service()


if __name__ == "__main__":
    raise SystemExit(main())
