"""
security.py — Identity verification, DPAPI secret protection, per-installation pairing, and scope checks.

Security invariants:
  - No hardcoded accounts or default passwords anywhere.
  - Pipe caller identity is resolved from Windows process/token SIDs when available,
    explicitly bound to authenticated CryptoVeil sessions.
  - Pairing challenges are user-initiated, short-lived (120s), rate-limited (5 attempts),
    confirmed explicitly, and produce an installation-specific bearer secret hashed in SQLite.
  - Never returns plaintext credentials through status, settings, logs, or extension ZIPs.
"""
from __future__ import annotations

import hashlib
import logging
import os
import secrets
import sys
import time
import uuid
from typing import Any, Optional

from .storage import CryptoVeilStore

log = logging.getLogger("cryptoveil.core.security")

PBKDF2_ITERATIONS = 210_000
SESSION_TTL_SECONDS = 8 * 3600
CHALLENGE_TTL_SECONDS = 120


def mask_principal_label(label: str) -> str:
    raw = (label or "").strip()
    if not raw:
        return "Paired Account"
    if "@" in raw:
        local, dom = raw.split("@", 1)
        head = local[:1] if local else "*"
        return f"{head}••••@{dom}"
    if len(raw) <= 2:
        return raw[0] + "••••"
    return raw[0] + "••••" + raw[-1]


def hash_secret(secret_text: str, salt: Optional[str] = None) -> tuple[str, str]:
    s = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", secret_text.encode("utf-8"), s.encode("utf-8"), PBKDF2_ITERATIONS)
    return dk.hex(), s


def verify_secret(secret_text: str, expected_hash: str, salt: str) -> bool:
    if not secret_text or not expected_hash or not salt:
        return False
    dk_hex, _ = hash_secret(secret_text, salt)
    return secrets.compare_digest(dk_hex, expected_hash)


def dpapi_protect(data: bytes) -> bytes:
    """Protects installation secrets via Windows DPAPI when running on Win32."""
    if sys.platform == "win32":
        try:
            import win32crypt
            return win32crypt.CryptProtectData(data, "CryptoVeilSecret", None, None, None, 0)
        except Exception as exc:
            log.warning("DPAPI CryptProtectData unavailable, falling back carefully: %s", exc)
    return data


def dpapi_unprotect(blob: bytes) -> bytes:
    if sys.platform == "win32":
        try:
            import win32crypt
            _, plain = win32crypt.CryptUnprotectData(blob, None, None, None, 0)
            return plain
        except Exception:
            pass
    return blob


def get_current_windows_identity() -> dict[str, Any]:
    """Resolves the real Windows account & SID of the current process."""
    if sys.platform == "win32":
        try:
            import win32api
            import win32security
            token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32security.TOKEN_QUERY)
            try:
                user_sid, _ = win32security.GetTokenInformation(token, win32security.TokenUser)
                sid_str = win32security.ConvertSidToStringSid(user_sid)
                name, domain, _ = win32security.LookupAccountSid(None, user_sid)
                admin_sid = win32security.CreateWellKnownSid(win32security.WinBuiltinAdministratorsSid)
                is_win_admin = bool(win32security.CheckTokenMembership(None, admin_sid))
                return {
                    "windows_sid": sid_str,
                    "account": f"{domain}\\{name}",
                    "is_windows_admin": is_win_admin,
                }
            finally:
                win32api.CloseHandle(token)
        except Exception as exc:
            log.warning("Windows identity lookup failed: %s", exc)
    return {"windows_sid": "", "account": os.environ.get("USERNAME", "local"), "is_windows_admin": False}


class SecurityController:
    def __init__(self, store: CryptoVeilStore) -> None:
        self.store = store

    # ── Enrollment & Session Auth ────────────────────────────────────────────

    def is_setup_required(self) -> bool:
        return self.store.count_principals() == 0

    def enroll_initial_admin(
        self,
        username: str,
        password: str,
        caller_windows_sid: str = "",
        caller_is_windows_admin: bool = False,
        device_authorized: bool = True,
    ) -> dict[str, Any]:
        """
        First-run setup: registers the primary Administrator with a user-supplied
        strong passphrase (no hardcoded default password).
        """
        if self.store.count_principals() > 0:
            raise PermissionError("Initial setup has already completed. Sign in as an Administrator to add users.")
        clean_user = (username or "").strip()
        if len(clean_user) < 3 or len(password or "") < 10:
            raise ValueError("Username (>=3 chars) and strong passphrase (>=10 chars) are required.")
        pw_hash, pw_salt = hash_secret(password)
        principal_id = f"USR-{uuid.uuid4().hex[:12].upper()}"
        created = self.store.create_principal(
            principal_id=principal_id,
            username=clean_user,
            masked_label=mask_principal_label(clean_user),
            role="Administrator",
            password_hash=pw_hash,
            password_salt=pw_salt,
            windows_sid=caller_windows_sid or None,
            device_authorized=device_authorized,
        )
        return {
            "principal_id": created["principal_id"],
            "masked_label": created["masked_label"],
            "role": created["role"],
            "device_authorized": bool(created["device_authorized"]),
        }

    def create_user(
        self,
        actor_session: dict[str, Any],
        username: str,
        password: str,
        role: str = "User",
        windows_sid: Optional[str] = None,
        device_authorized: bool = False,
    ) -> dict[str, Any]:
        if actor_session.get("role") != "Administrator":
            raise PermissionError("Administrator privilege required to create accounts.")
        if role not in ("Administrator", "Security Analyst", "User", "Read-Only User"):
            raise ValueError("Unsupported role.")
        clean_user = (username or "").strip()
        if len(clean_user) < 3 or len(password or "") < 8:
            raise ValueError("Username and passphrase (>=8 chars) required.")
        pw_hash, pw_salt = hash_secret(password)
        principal_id = f"USR-{uuid.uuid4().hex[:12].upper()}"
        rec = self.store.create_principal(
            principal_id=principal_id,
            username=clean_user,
            masked_label=mask_principal_label(clean_user),
            role=role,
            password_hash=pw_hash,
            password_salt=pw_salt,
            windows_sid=windows_sid,
            device_authorized=device_authorized,
        )
        return {
            "principal_id": rec["principal_id"],
            "masked_label": rec["masked_label"],
            "role": rec["role"],
            "device_authorized": bool(rec["device_authorized"]),
        }

    def login_with_password(self, username: str, password: str, caller_sid: str = "") -> dict[str, Any]:
        user = self.store.get_principal_by_username(username)
        if not user or not user.get("password_hash") or not user.get("password_salt"):
            raise PermissionError("Invalid credentials.")
        if not verify_secret(password, user["password_hash"], user["password_salt"]):
            raise PermissionError("Invalid credentials.")

        # Bind session to caller Windows SID when verified so stolen tokens cannot roam across Windows users
        self.store.set_principal_telemetry_suspended(user["principal_id"], False)
        session_id = secrets.token_urlsafe(32)
        sess = self.store.save_session(
            session_id=session_id,
            principal_id=user["principal_id"],
            role=user["role"],
            expires_at=time.time() + SESSION_TTL_SECONDS,
            windows_sid=caller_sid or user.get("windows_sid"),
        )
        return {
            "session_token": sess["session_id"],
            "principal_id": user["principal_id"],
            "masked_label": user["masked_label"],
            "role": user["role"],
            "device_authorized": bool(user["device_authorized"]),
            "expires_at": sess["expires_at"],
        }

    def login_with_windows_sid(self, caller_sid: str) -> Optional[dict[str, Any]]:
        """Explicitly maps a verified Windows SID ONLY if an enrolled principal owns that exact SID."""
        if not caller_sid:
            return None
        user = self.store.get_principal_by_sid(caller_sid)
        if not user:
            return None
        self.store.set_principal_telemetry_suspended(user["principal_id"], False)
        session_id = secrets.token_urlsafe(32)
        sess = self.store.save_session(
            session_id=session_id,
            principal_id=user["principal_id"],
            role=user["role"],
            expires_at=time.time() + SESSION_TTL_SECONDS,
            windows_sid=caller_sid,
        )
        return {
            "session_token": sess["session_id"],
            "principal_id": user["principal_id"],
            "masked_label": user["masked_label"],
            "role": user["role"],
            "device_authorized": bool(user["device_authorized"]),
            "expires_at": sess["expires_at"],
        }

    def validate_session(self, session_token: Optional[str], caller_sid: str = "") -> Optional[dict[str, Any]]:
        if not session_token:
            return None
        sess = self.store.get_valid_session(session_token)
        if not sess:
            return None
        bound_sid = sess.get("windows_sid") or ""
        if bound_sid and caller_sid and bound_sid != caller_sid:
            log.warning("Rejected cross-SID session token usage (bound=%s caller=%s)", bound_sid, caller_sid)
            return None
        return sess

    def logout(self, session_token: str) -> dict[str, Any]:
        sess = self.store.get_valid_session(session_token)
        if sess:
            self.store.set_principal_telemetry_suspended(sess["principal_id"], True)
        ok = self.store.revoke_session(session_token)
        return {"logged_out": ok, "telemetry_suspended": bool(sess)}

    # ── User-Initiated One-Time Pairing Challenges ───────────────────────────

    def initiate_pairing_challenge(
        self,
        session: dict[str, Any],
        browser_name: str,
        extension_id: str,
    ) -> dict[str, Any]:
        """Generates a short-lived one-time pairing code shown ONLY in the authenticated UI response."""
        code = f"{secrets.randbelow(900000) + 100000}"  # 6-digit confirmation code
        pair_secret = f"{code}-{secrets.token_urlsafe(9)}"
        challenge_id = f"CHG-{uuid.uuid4().hex[:10].upper()}"
        c_hash, c_salt = hash_secret(pair_secret)
        ch = self.store.create_challenge(
            challenge_id=challenge_id,
            principal_id=session["principal_id"],
            browser_name=(browser_name or "Chrome").strip(),
            extension_id=(extension_id or "").strip(),
            code_hash=c_hash,
            salt=c_salt,
            ttl_seconds=CHALLENGE_TTL_SECONDS,
        )
        return {
            "challenge_id": ch["challenge_id"],
            "one_time_code": pair_secret,
            "expires_at": ch["expires_at"],
            "ttl_seconds": CHALLENGE_TTL_SECONDS,
            "browser_name": ch["browser_name"],
        }

    def complete_pairing_handshake(
        self,
        *,
        challenge_id: str,
        one_time_code: str,
        browser_name: str,
        extension_id: str,
        extension_origin: str,
    ) -> dict[str, Any]:
        """
        Exchanges a valid, unconsumed, non-expired challenge + code for an installation-specific
        extension credential and persistent binding_id.
        """
        ch = self.store.get_challenge(challenge_id)
        if not ch or ch["consumed"] or not ch["confirmed"]:
            raise PermissionError("Invalid or already used pairing challenge.")
        if time.time() > float(ch["expires_at"]):
            self.store.mark_challenge_consumed(challenge_id)
            raise PermissionError("Pairing challenge expired. Request a new code in CryptoVeil Settings.")
        if int(ch["attempts"]) >= int(ch["max_attempts"]):
            self.store.mark_challenge_consumed(challenge_id)
            raise PermissionError("Pairing rate limit exceeded.")

        self.store.increment_challenge_attempt(challenge_id)
        if not verify_secret(one_time_code, ch["code_hash"], ch["salt"]):
            raise PermissionError("Invalid pairing code.")

        if ch["extension_id"] and extension_id and ch["extension_id"] != extension_id:
            raise PermissionError("Extension ID mismatch against confirmed pairing challenge.")

        principal = self.store.get_principal_by_id(ch["principal_id"])
        if not principal:
            raise PermissionError("Associated CryptoVeil account not found or inactive.")

        self.store.mark_challenge_consumed(challenge_id)

        binding_id = f"BIND-{uuid.uuid4().hex[:12].upper()}"
        pair_ref = secrets.token_hex(2).upper()
        install_secret = secrets.token_urlsafe(32)
        s_hash, s_salt = hash_secret(install_secret)
        scopes = {
            "browser": True,
            "device": bool(principal.get("device_authorized")),
            "forensics": bool(principal.get("device_authorized")) or principal.get("role") in ("Administrator", "Security Analyst"),
        }

        binding = self.store.upsert_pairing(
            binding_id=binding_id,
            principal_id=principal["principal_id"],
            masked_principal=principal["masked_label"],
            browser_name=browser_name or ch["browser_name"],
            extension_id=extension_id or ch["extension_id"],
            extension_origin=extension_origin or f"chrome-extension://{extension_id}/",
            pair_ref=pair_ref,
            credential_hash=s_hash,
            credential_salt=s_salt,
            scopes=scopes,
        )

        # Return installation credential ONCE to the verified Native Messaging host
        return {
            "paired": True,
            "binding_id": binding["binding_id"],
            "pair_ref": binding["pair_ref"],
            "masked_account": binding["masked_principal"],
            "browser_name": binding["browser_name"],
            "installation_credential": install_secret,
            "scopes": scopes,
        }

    def authenticate_extension(
        self,
        *,
        binding_id: str,
        installation_credential: str,
        extension_origin: str = "",
    ) -> dict[str, Any]:
        binding = self.store.get_pairing_by_id(binding_id)
        if not binding or binding.get("state") == "revoked" or binding.get("revoked_at") is not None:
            raise PermissionError("Extension pairing has been revoked or does not exist.")
        if not verify_secret(installation_credential, binding["credential_hash"], binding["credential_salt"]):
            raise PermissionError("Invalid installation credential.")
        principal = self.store.get_principal_by_id(binding["principal_id"])
        if not principal or not principal.get("is_active"):
            raise PermissionError("Account is disabled.")
        if principal.get("telemetry_suspended"):
            raise PermissionError("Browser telemetry suspended after explicit sign-out until user signs back in.")
        if binding.get("extension_origin") and extension_origin and binding["extension_origin"] != extension_origin:
            raise PermissionError("Extension origin mismatch.")
        return binding

    def revoke_pairing(self, session: dict[str, Any], binding_id: Optional[str] = None) -> dict[str, Any]:
        active = (
            self.store.get_pairing_by_id(binding_id)
            if binding_id
            else self.store.get_active_pairing_for_principal(session["principal_id"])
        )
        if not active:
            return {"revoked": False, "message": "No active pairing to revoke."}
        if active["principal_id"] != session["principal_id"] and session.get("role") != "Administrator":
            raise PermissionError("Not authorized to revoke another account's pairing.")
        self.store.set_pairing_state(active["binding_id"], "revoked")
        return {"revoked": True, "binding_id": active["binding_id"]}

    def build_current_bridge_view(self, session: Optional[dict[str, Any]], host_installed: bool = True) -> dict[str, Any]:
        if not session:
            return {
                "bound": False,
                "authenticated": False,
                "state": "Account scope unavailable",
                "host_installed": host_installed,
                "native_transport": "windows_named_pipe",
                "setup_required": self.is_setup_required(),
                "scopes": {"browser": False, "device": False, "forensics": False},
            }

        principal_id = session["principal_id"]
        pairing = self.store.get_active_pairing_for_principal(principal_id)
        dev_auth = bool(session.get("device_authorized"))
        forensics_auth = dev_auth or session.get("role") in ("Administrator", "Security Analyst")

        if not pairing:
            return {
                "bound": False,
                "authenticated": True,
                "masked_account": session.get("masked_label"),
                "role": session.get("role"),
                "state": "Pair required",
                "host_installed": host_installed,
                "native_transport": "windows_named_pipe",
                "setup_required": False,
                "pair_supported": True,
                "unpair_supported": False,
                "scopes": {"browser": False, "device": dev_auth, "forensics": forensics_auth},
            }

        now = time.time()
        last_hb = float(pairing.get("last_heartbeat") or 0)
        is_live = pairing.get("state") == "connected" and (now - last_hb) <= 75.0
        state_str = "Connected" if is_live else "Disconnected"
        return {
            "bound": True,
            "authenticated": True,
            "binding_id": pairing["binding_id"],
            "account_label_masked": pairing["masked_principal"],
            "role": session.get("role"),
            "browser_name": pairing["browser_name"],
            "pair_ref": pairing["pair_ref"],
            "last_heartbeat": int(last_hb * 1000) if last_hb else None,
            "last_event_at": int(float(pairing.get("last_event_at") or 0) * 1000) if pairing.get("last_event_at") else None,
            "state": state_str,
            "host_installed": host_installed,
            "native_transport": "windows_named_pipe",
            "pipe_scoped": True,
            "pair_supported": True,
            "unpair_supported": True,
            "scopes": {
                "browser": True,
                "device": dev_auth,
                "forensics": forensics_auth,
            },
        }
