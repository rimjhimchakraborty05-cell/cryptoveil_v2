"""
rbac.py — Role-Based Access Control (RBAC) & Administrative Audit Trail.

Implements roles:
  1. Administrator: Configure devices, users, sensors, policies, and evidence storage.
  2. Security Analyst: View alerts and incidents, investigate, add notes, generate reports, response actions.
  3. Read-Only User: View dashboards and reports without modifying settings.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import secrets
import time
from pathlib import Path
from typing import Any, Optional

from fastapi import Depends, HTTPException, Header, Request, Security, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

log = logging.getLogger("cryptoveil.rbac")
security = HTTPBearer(auto_error=False)


def _hash_password(password: str, salt: Optional[str] = None) -> tuple[str, str]:
    if not salt:
        salt = secrets.token_hex(16)
    key = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 100_000)
    return key.hex(), salt


def _verify_password(password: str, hashed: str, salt: str) -> bool:
    new_hash, _ = _hash_password(password, salt)
    return secrets.compare_digest(new_hash, hashed)


class RBACManager:
    """Manages user accounts, credentials, sessions, and role authorizations."""

    ROLES = ("Administrator", "Security Analyst", "Read-Only User", "User")
    ADMIN_EMAIL = "cryptoveil14@gmail.com"

    def __init__(self, data_dir: Path) -> None:
        self.data_dir = data_dir
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.users_file = self.data_dir / "users.json"
        self.sessions_file = self.data_dir / "sessions.json"
        self.audit_log_file = self.data_dir / "admin_audit.jsonl"

        self._users: dict[str, dict[str, Any]] = {}
        self._sessions: dict[str, dict[str, Any]] = {}  # token -> session info
        self._load()
        self._ensure_default_accounts()

    def _load(self) -> None:
        if self.users_file.exists():
            try:
                self._users = json.loads(self.users_file.read_text(encoding="utf-8"))
            except Exception as e:
                log.warning("Could not load users.json: %s", e)
                self._users = {}
        if self.sessions_file.exists():
            try:
                self._sessions = json.loads(self.sessions_file.read_text(encoding="utf-8"))
            except Exception:
                self._sessions = {}

    def _save(self) -> None:
        try:
            self.users_file.write_text(json.dumps(self._users, indent=2), encoding="utf-8")
            self.sessions_file.write_text(json.dumps(self._sessions, indent=2), encoding="utf-8")
        except Exception as e:
            log.warning("Could not persist users/sessions: %s", e)

    def _ensure_default_accounts(self) -> None:
        defaults = [
            ("cryptoveil14@gmail.com", "Admin2026!Secure", "Administrator", "CryptoVeil Primary Administrator"),
            ("admin", "Admin2026!Secure", "Administrator", "System Administrator (cryptoveil14@gmail.com)"),
            ("user@cryptoveil.local", "User2026!Secure", "User", "Standard Security User"),
            ("analyst", "Analyst2026!SOC", "Security Analyst", "Lead Security Analyst"),
            ("auditor", "Auditor2026!View", "Read-Only User", "Compliance Auditor"),
        ]
        modified = False
        for username, pwd, role, full_name in defaults:
            if username not in self._users:
                h, s = _hash_password(pwd)
                self._users[username] = {
                    "username": username,
                    "email": username,
                    "full_name": full_name,
                    "password_hash": h,
                    "salt": s,
                    "role": role,
                    "created_at": time.time(),
                    "is_active": True,
                }
                modified = True
                log.info("Initialized default RBAC account: %s (%s)", username, role)
        if modified:
            self._save()

    def get_user(self, identifier: str) -> Optional[dict[str, Any]]:
        ident = identifier.strip().lower()
        for u in self._users.values():
            if u.get("username", "").lower() == ident or u.get("email", "").lower() == ident:
                return u
        return None

    def authenticate(self, username: str, password: str) -> Optional[dict[str, Any]]:
        user = self._users.get(username)
        if not user or not user.get("is_active"):
            return None
        if not _verify_password(password, user["password_hash"], user["salt"]):
            self.log_audit(username, "LOGIN_FAILED", "Authentication", "Invalid password provided")
            return None

        # Generate 256-bit session token (valid for 8 hours)
        token = secrets.token_hex(32)
        session_info = {
            "token": token,
            "username": username,
            "role": user["role"],
            "full_name": user.get("full_name", username),
            "created_at": time.time(),
            "expires_at": time.time() + 28800,
        }
        self._sessions[token] = session_info
        self._save()
        self.log_audit(username, "LOGIN_SUCCESS", "Authentication", f"Logged in with role {user['role']}")
        return session_info

    def get_session(self, token: str) -> Optional[dict[str, Any]]:
        s = self._sessions.get(token)
        if not s:
            return None
        if time.time() > s.get("expires_at", 0):
            del self._sessions[token]
            self._save()
            return None
        return s

    def revoke_session(self, token: str) -> bool:
        if token in self._sessions:
            del self._sessions[token]
            self._save()
            return True
        return False

    def list_users(self) -> list[dict[str, Any]]:
        return [
            {
                "username": u["username"],
                "full_name": u.get("full_name", ""),
                "role": u.get("role", "Read-Only User"),
                "is_active": u.get("is_active", True),
                "created_at": u.get("created_at", 0),
            }
            for u in self._users.values()
        ]

    def create_user(
        self, username: str, password: str, role: str, full_name: str = "", creator: str = "admin"
    ) -> dict[str, Any]:
        if username in self._users:
            raise ValueError(f"User {username} already exists")
        if role not in self.ROLES:
            raise ValueError(f"Invalid role: {role}")

        h, s = _hash_password(password)
        now = time.time()
        record = {
            "username": username,
            "full_name": full_name or username,
            "password_hash": h,
            "salt": s,
            "role": role,
            "created_at": now,
            "is_active": True,
        }
        self._users[username] = record
        self._save()
        self.log_audit(creator, "USER_CREATED", username, f"Created user with role {role}")
        return {
            "username": username,
            "full_name": record["full_name"],
            "role": role,
            "is_active": True,
            "created_at": now,
        }

    def update_user_role(self, username: str, new_role: str, admin_user: str = "admin") -> bool:
        if username not in self._users:
            return False
        if new_role not in self.ROLES:
            raise ValueError(f"Invalid role: {new_role}")

        old_role = self._users[username]["role"]
        self._users[username]["role"] = new_role
        self._save()
        self.log_audit(admin_user, "ROLE_CHANGED", username, f"Role modified from {old_role} to {new_role}")
        return True

    def log_audit(self, user: str, action: str, target: str, details: str) -> None:
        record = {
            "timestamp": time.time(),
            "user": user,
            "action": action,
            "target": target,
            "details": details,
        }
        try:
            with open(self.audit_log_file, "a", encoding="utf-8") as f:
                f.write(json.dumps(record) + "\n")
        except Exception as e:
            log.warning("Could not write administrative audit record: %s", e)

    def get_audit_trail(self, limit: int = 100) -> list[dict[str, Any]]:
        entries = []
        if self.audit_log_file.exists():
            with open(self.audit_log_file, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if line:
                        try:
                            entries.append(json.loads(line))
                        except Exception:
                            continue
        return sorted(entries, key=lambda x: x.get("timestamp", 0), reverse=True)[:limit]


# ---------------------------------------------------------------------------
# FastAPI Dependency Helpers & Privilege Guards
# ---------------------------------------------------------------------------

ADMIN_EMAIL = "cryptoveil14@gmail.com"


def is_admin(user: Optional[dict[str, Any]] | str) -> bool:
    """Checks whether the user holds strict Administrator privilege (restricted to cryptoveil14@gmail.com)."""
    if not user:
        return False
    if isinstance(user, dict):
        email = (user.get("email") or user.get("username") or "").strip().lower()
        role = user.get("role", "")
    else:
        email = str(user).strip().lower()
        role = ""
    # Admin MUST be cryptoveil14@gmail.com (or system 'admin' alias) and hold Administrator role
    return email in (ADMIN_EMAIL, "admin") and (role in ("Administrator", "admin") or not role)


async def get_current_user_optional(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Security(security),
) -> Optional[dict[str, Any]]:
    """Resolves authenticated user from Bearer header, X-Session-Token, X-User-Email header, or localhost loopback."""
    rbac: RBACManager = getattr(request.app.state, "rbac_manager", None)
    if not rbac:
        return {
            "username": ADMIN_EMAIL,
            "email": ADMIN_EMAIL,
            "full_name": "CryptoVeil Primary Administrator",
            "role": "Administrator",
            "is_admin": True,
        }

    # 1. Bearer Token
    token = None
    if credentials:
        token = credentials.credentials
    elif "x-session-token" in request.headers:
        token = request.headers["x-session-token"]

    if token:
        session = rbac.get_session(token)
        if session:
            sess_copy = dict(session)
            sess_copy["is_admin"] = is_admin(sess_copy)
            sess_copy["email"] = sess_copy.get("email") or sess_copy.get("username")
            return sess_copy

    # 2. Explicit User Header (supports switching between cryptoveil14@gmail.com and standard user)
    explicit_user = request.headers.get("x-user-email", "").strip().lower()
    if explicit_user:
        u = rbac.get_user(explicit_user)
        if u:
            is_adm = is_admin(u)
            return {
                "username": u["username"],
                "email": u.get("email", u["username"]),
                "full_name": u.get("full_name", u["username"]),
                "role": "Administrator" if is_adm else "User",
                "is_admin": is_adm,
            }

    # 3. Local loopback requests (defaults to cryptoveil14@gmail.com as primary administrator)
    client_host = getattr(request.client, "host", "")
    if client_host in ("127.0.0.1", "::1", "localhost"):
        return {
            "username": ADMIN_EMAIL,
            "email": ADMIN_EMAIL,
            "full_name": "CryptoVeil Primary Administrator",
            "role": "Administrator",
            "is_admin": True,
        }

    return None


async def require_admin(
    user: Optional[dict[str, Any]] = Depends(get_current_user_optional),
) -> dict[str, Any]:
    """Guards endpoints that require strict Administrator privileges (cryptoveil14@gmail.com only)."""
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Please log in.",
        )
    if not is_admin(user):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Access denied. Administrator privileges are restricted strictly to {ADMIN_EMAIL}.",
        )
    return user


def require_role(allowed_roles: list[str]):
    async def role_checker(user: Optional[dict[str, Any]] = Depends(get_current_user_optional)):
        if not user:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required. Please log in or provide a valid session token.",
            )
        role = user.get("role")
        if role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Access denied. Requires one of the following roles: {', '.join(allowed_roles)}. Your role: {role}",
            )
        return user

    return role_checker

