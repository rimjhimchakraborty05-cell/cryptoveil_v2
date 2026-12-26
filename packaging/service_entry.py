"""
service_entry.py — Frozen PyInstaller entrypoint for CryptoVeilAgent Windows Service.
"""
from agent.service.win_service import main

if __name__ == "__main__":
    main()
