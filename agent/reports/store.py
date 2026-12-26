"""
store.py — Persists generated daily reports so they remain accessible after
an application restart, for as long as the local data store exists (per the
requirement: "until my application is active, daily reports must be
available").
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Optional


class ReportStore:
    def __init__(self, reports_dir: str | Path) -> None:
        self._dir = Path(reports_dir)
        self._dir.mkdir(parents=True, exist_ok=True)

    def _scope_dir(self, scope_key: Optional[str]) -> Path:
        if not scope_key or scope_key == "default":
            return self._dir
        safe = "".join(c for c in scope_key if c.isalnum() or c in ("-", "_")) or "default"
        d = self._dir / safe
        d.mkdir(parents=True, exist_ok=True)
        return d

    def save(self, report: dict[str, Any], scope_key: str = "default") -> None:
        path = self._scope_dir(scope_key) / f"{report['date']}.json"
        path.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")

    def get(self, date_str: str, scope_key: str = "default") -> Optional[dict[str, Any]]:
        path = self._scope_dir(scope_key) / f"{date_str}.json"
        if not path.exists():
            return None
        return json.loads(path.read_text(encoding="utf-8"))

    def list_reports(self, scope_key: str = "default") -> list[dict[str, Any]]:
        summaries = []
        target_dir = self._scope_dir(scope_key)
        for path in sorted(target_dir.glob("*.json"), reverse=True):
            try:
                report = json.loads(path.read_text(encoding="utf-8"))
                summary = report["executive_summary"]
                summaries.append({
                    "date": report["date"],
                    "generation_mode": report.get("generation_mode", "manual"),
                    "total_events": summary["total_events"],
                    "threats_detected": summary["threats_detected"],
                    "threats_blocked": summary.get("threats_blocked", 0),
                    "overall_status": summary["overall_status"],
                    "integrity_verified": report["forensic_integrity"]["hash_chain_verified"],
                })
            except Exception:
                continue
        return summaries

    def exists(self, date_str: str, scope_key: str = "default") -> bool:
        return (self._scope_dir(scope_key) / f"{date_str}.json").exists()
