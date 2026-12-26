"""
paths.py — Canonical Windows installation, ProgramData, LocalAppData, and packaging path resolution.

Separates:
  - Read-only binaries & packaged UI/extension assets (Program Files\\CryptoVeil in release, repo root in dev)
  - Service-owned durable storage (ProgramData\\CryptoVeil)
  - Standard-user WebView2 cache & UI preferences (LocalAppData\\CryptoVeil)
  - Intentional, backed-up legacy evidence migration (never imports old shared tokens/passwords)
"""
from __future__ import annotations

import os
import shutil
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class CryptoVeilPaths:
    install_dir: Path
    ui_dir: Path
    extension_dir: Path
    rules_path: Path
    program_data_dir: Path
    db_path: Path
    audit_dir: Path
    keys_dir: Path
    reports_dir: Path
    seals_dir: Path
    watch_dir: Path
    offhost_dir: Path
    service_log_dir: Path
    local_app_data_dir: Path
    webview_profile_dir: Path
    desktop_host_exe: Path
    browser_host_exe: Path
    agent_exe: Path


def _is_frozen() -> bool:
    return bool(getattr(sys, "frozen", False))


def resolve_install_dir() -> Path:
    env_dir = os.environ.get("CRYPTOVEIL_INSTALL_DIR")
    if env_dir:
        return Path(env_dir).resolve()
    if _is_frozen():
        exe_dir = Path(sys.executable).resolve().parent
        if exe_dir.name.lower() == "agent" and (
            (exe_dir.parent / "CryptoVeilDesktop.exe").exists()
            or (exe_dir.parent / "ui").exists()
        ):
            return exe_dir.parent
        return exe_dir
    return Path(__file__).resolve().parents[2]


def _pick_existing(*candidates: Path) -> Path:
    for c in candidates:
        if c.exists():
            return c.resolve()
    return candidates[0].resolve()


def resolve_paths() -> CryptoVeilPaths:
    install_dir = resolve_install_dir()
    meipass = getattr(sys, "_MEIPASS", None)
    internal_dir = Path(meipass).resolve() if meipass else (install_dir / "_internal")

    ui_env = os.environ.get("CRYPTOVEIL_UI_DIR")
    ui_dir = Path(ui_env).resolve() if ui_env else _pick_existing(
        install_dir / "ui",
        install_dir / "dashboard",
        internal_dir / "ui",
        internal_dir / "dashboard",
    )

    ext_env = os.environ.get("CRYPTOVEIL_EXTENSION_DIR")
    extension_dir = Path(ext_env).resolve() if ext_env else _pick_existing(
        install_dir / "extension",
        internal_dir / "extension",
    )

    rules_env = os.environ.get("CRYPTOVEIL_RULES_PATH")
    rules_path = Path(rules_env).resolve() if rules_env else _pick_existing(
        install_dir / "process_rules.json",
        internal_dir / "process_rules.json",
    )

    pd_env = (
        os.environ.get("CRYPTOVEIL_PROGRAMDATA_DIR")
        or os.environ.get("CRYPTOVEIL_PROGRAM_DATA")
        or os.environ.get("CRYPTOVEIL_DATA_DIR")
    )
    if pd_env:
        program_data_dir = Path(pd_env).resolve()
    elif _is_frozen():
        pd_root = os.environ.get("ProgramData") or os.environ.get("ALLUSERSPROFILE") or "C:\\ProgramData"
        program_data_dir = (Path(pd_root) / "CryptoVeil").resolve()
    else:
        # Development workspace overrideable durable state (never written inside packaged build)
        pd_root = os.environ.get("LOCALAPPDATA") or str(install_dir)
        program_data_dir = (Path(pd_root) / "CryptoVeil" / "ServiceState").resolve()

    local_app_env = os.environ.get("CRYPTOVEIL_LOCALAPPDATA_DIR")
    if local_app_env:
        local_app_data_dir = Path(local_app_env).resolve()
    else:
        lad = os.environ.get("LOCALAPPDATA") or str(Path.home())
        local_app_data_dir = (Path(lad) / "CryptoVeil").resolve()

    audit_dir = program_data_dir / "audit"
    keys_dir = program_data_dir / "keys"
    reports_dir = program_data_dir / "reports"
    seals_dir = program_data_dir / "daily_seals"
    watch_dir = Path(os.environ.get("CRYPTOVEIL_WATCH_DIR", str(program_data_dir / "watch"))).resolve()
    offhost_dir = Path(os.environ.get("CRYPTOVEIL_OFFHOST_DIR", str(program_data_dir / "offhost_evidence"))).resolve()
    service_log_dir = program_data_dir / "logs"

    return CryptoVeilPaths(
        install_dir=install_dir,
        ui_dir=ui_dir,
        extension_dir=extension_dir,
        rules_path=rules_path,
        program_data_dir=program_data_dir,
        db_path=program_data_dir / "db" / "cryptoveil.db",
        audit_dir=audit_dir,
        keys_dir=keys_dir,
        reports_dir=reports_dir,
        seals_dir=seals_dir,
        watch_dir=watch_dir,
        offhost_dir=offhost_dir,
        service_log_dir=service_log_dir,
        local_app_data_dir=local_app_data_dir,
        webview_profile_dir=local_app_data_dir / "WebView2Profile",
        desktop_host_exe=_pick_existing(
            install_dir / "CryptoVeilDesktop.exe",
            install_dir / "native_hosts" / "bin" / "CryptoVeilDesktop.exe",
        ),
        browser_host_exe=_pick_existing(
            install_dir / "CryptoVeilBrowserHost.exe",
            install_dir / "native_hosts" / "bin" / "CryptoVeilBrowserHost.exe",
        ),
        agent_exe=_pick_existing(
            install_dir / "agent" / "CryptoVeilAgent.exe",
            install_dir / "CryptoVeilAgent.exe",
            install_dir / "build" / "staging" / "CryptoVeil" / "agent" / "CryptoVeilAgent.exe",
        ),
    )


def ensure_service_directories(paths: CryptoVeilPaths) -> None:
    for d in (
        paths.program_data_dir,
        paths.db_path.parent,
        paths.audit_dir,
        paths.keys_dir,
        paths.reports_dir,
        paths.seals_dir,
        paths.watch_dir,
        paths.offhost_dir,
        paths.service_log_dir,
    ):
        d.mkdir(parents=True, exist_ok=True)


def backup_existing_state(paths: CryptoVeilPaths, tag: str = "migration") -> Path | None:
    """Creates a timestamped backup of SQLite and audit logs prior to schema/version migration."""
    if not paths.program_data_dir.exists():
        return None
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    backup_dir = paths.program_data_dir / "backups" / f"{tag}_{stamp}"
    copied = False
    for src in (paths.db_path, paths.audit_dir / "audit_log.jsonl", paths.audit_dir / "checkpoints.jsonl"):
        if src.exists():
            backup_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, backup_dir / src.name)
            copied = True
    return backup_dir if copied else None


def import_legacy_evidence_directory(
    legacy_data_dir: Path,
    target_paths: CryptoVeilPaths,
    import_actor: str,
) -> dict[str, Any]:
    """
    Intentionally imports legacy append-only evidence logs and historical public keys.
    Explicitly refuses to import legacy bridge tokens, default passwords, or session files.
    """
    legacy_dir = Path(legacy_data_dir).resolve()
    if not legacy_dir.exists():
        raise FileNotFoundError(f"Legacy directory does not exist: {legacy_dir}")

    backup_dir = backup_existing_state(target_paths, tag="legacy_import")
    ensure_service_directories(target_paths)

    result: dict[str, Any] = {
        "imported_at": time.time(),
        "actor": import_actor,
        "backup_path": str(backup_dir) if backup_dir else None,
        "imported_files": [],
        "ignored_secrets": [],
        "historical_public_keys_preserved": False,
        "uncertainty_note": (
            "Legacy private keys and shared bridge tokens are not reused for active sessions. "
            "If ed25519_key.pem existed in legacy data, only its public verification key is registered as historical."
        ),
    }

    # Explicitly refuse old shared tokens/passwords/sessions
    for forbidden in ("bridge_token.json", "users.json", "sessions.json"):
        if (legacy_dir / forbidden).exists():
            result["ignored_secrets"].append(forbidden)

    for rel_src, rel_dst in (
        ("audit_log.jsonl", target_paths.audit_dir / "audit_log.jsonl"),
        ("checkpoints.jsonl", target_paths.audit_dir / "checkpoints.jsonl"),
    ):
        src = legacy_dir / rel_src
        if src.exists() and not rel_dst.exists():
            shutil.copy2(src, rel_dst)
            result["imported_files"].append(rel_src)

    legacy_seals = legacy_dir / "daily_seals"
    if legacy_seals.exists():
        for sf in legacy_seals.glob("*.json"):
            dst = target_paths.seals_dir / sf.name
            if not dst.exists():
                shutil.copy2(sf, dst)
                result["imported_files"].append(f"daily_seals/{sf.name}")

    legacy_key = legacy_dir / "ed25519_key.pem"
    if legacy_key.exists():
        from cryptography.hazmat.primitives import serialization
        try:
            priv = serialization.load_pem_private_key(legacy_key.read_bytes(), password=None)
            pub_hex = priv.public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            ).hex()
            result["historical_public_key_hex"] = pub_hex
            result["historical_public_keys_preserved"] = True
        except Exception as exc:
            result["uncertainty_note"] += f" Could not parse legacy key public half: {exc}"

    return result
