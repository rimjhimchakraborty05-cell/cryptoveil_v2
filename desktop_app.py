"""
desktop_app.py — Launches the native Windows CryptoVeilDesktop.exe WebView2 host (zero HTTP/localhost).
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path


def main() -> int:
    root = Path(__file__).resolve().parent
    candidates = [
        Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "CryptoVeil" / "CryptoVeilDesktop.exe",
        root / "build" / "staging" / "CryptoVeil" / "CryptoVeilDesktop.exe",
        root / "native_hosts" / "bin" / "CryptoVeilDesktop.exe",
    ]
    for exe in candidates:
        if exe.exists():
            subprocess.Popen([str(exe)] + sys.argv[1:], cwd=str(exe.parent))
            return 0
    print("CryptoVeilDesktop.exe not found. Run packaging\\build_release.ps1 first.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
