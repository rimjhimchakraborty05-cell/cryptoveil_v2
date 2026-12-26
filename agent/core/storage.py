"""
storage.py — Transactional SQLite durability layer for CryptoVeil.

Stores:
  - Normalized, minimized events with monotonic service stream_cursor & idempotency
  - Authenticated principals & session bindings (zero hardcoded default accounts)
  - Per-installation extension pairings & short-lived challenges
  - Historical Ed25519 public verification keys (trust history)
  - Versioned cookie_audit assessments
  - Bounded durable off-host delivery jobs & retention metadata
  - Service settings & read-back verification state
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Optional

SCHEMA_VERSION = 2


class CryptoVeilStore:
    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False, timeout=15.0)
        self._conn.row_factory = sqlite3.Row
        self._init_db()

    def _init_db(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute("PRAGMA synchronous=NORMAL;")
            cur.execute("PRAGMA foreign_keys=ON;")
            cur.executescript(
                """
                CREATE TABLE IF NOT EXISTS meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS principals (
                    principal_id TEXT PRIMARY KEY,
                    username TEXT UNIQUE NOT NULL,
                    masked_label TEXT NOT NULL,
                    role TEXT NOT NULL,
                    windows_sid TEXT,
                    password_hash TEXT,
                    password_salt TEXT,
                    device_authorized INTEGER NOT NULL DEFAULT 0,
                    telemetry_suspended INTEGER NOT NULL DEFAULT 0,
                    is_active INTEGER NOT NULL DEFAULT 1,
                    created_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS sessions (
                    session_id TEXT PRIMARY KEY,
                    principal_id TEXT NOT NULL,
                    windows_sid TEXT,
                    role TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    FOREIGN KEY(principal_id) REFERENCES principals(principal_id)
                );

                CREATE TABLE IF NOT EXISTS pairing_challenges (
                    challenge_id TEXT PRIMARY KEY,
                    principal_id TEXT NOT NULL,
                    browser_name TEXT NOT NULL,
                    extension_id TEXT NOT NULL,
                    code_hash TEXT NOT NULL,
                    salt TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    max_attempts INTEGER NOT NULL DEFAULT 5,
                    confirmed INTEGER NOT NULL DEFAULT 0,
                    consumed INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS pairings (
                    binding_id TEXT PRIMARY KEY,
                    principal_id TEXT NOT NULL,
                    masked_principal TEXT NOT NULL,
                    browser_name TEXT NOT NULL,
                    extension_id TEXT NOT NULL,
                    extension_origin TEXT NOT NULL,
                    pair_ref TEXT NOT NULL,
                    credential_hash TEXT NOT NULL,
                    credential_salt TEXT NOT NULL,
                    state TEXT NOT NULL DEFAULT 'paired',
                    scopes_json TEXT NOT NULL,
                    last_heartbeat REAL DEFAULT 0,
                    last_event_at REAL DEFAULT 0,
                    created_at REAL NOT NULL,
                    revoked_at REAL DEFAULT NULL,
                    FOREIGN KEY(principal_id) REFERENCES principals(principal_id)
                );

                CREATE TABLE IF NOT EXISTS events (
                    stream_cursor INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL,
                    scope_type TEXT NOT NULL,
                    binding_id TEXT NOT NULL DEFAULT '',
                    principal_id TEXT NOT NULL DEFAULT '',
                    device_id TEXT NOT NULL,
                    source TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    origin TEXT NOT NULL DEFAULT 'live',
                    occurred_at REAL NOT NULL,
                    received_at REAL NOT NULL,
                    reason TEXT NOT NULL,
                    finding_limits TEXT NOT NULL,
                    mitre_id TEXT,
                    mitre_name TEXT,
                    audit_seq INTEGER,
                    payload_json TEXT NOT NULL,
                    UNIQUE(scope_type, binding_id, event_id)
                );
                CREATE INDEX IF NOT EXISTS idx_events_binding_cursor ON events(binding_id, stream_cursor);
                CREATE INDEX IF NOT EXISTS idx_events_scope_time ON events(scope_type, occurred_at);
                CREATE INDEX IF NOT EXISTS idx_events_audit_seq ON events(audit_seq);

                CREATE TABLE IF NOT EXISTS cookie_audits (
                    audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    binding_id TEXT NOT NULL,
                    domain TEXT NOT NULL,
                    assessed_at REAL NOT NULL,
                    coverage TEXT NOT NULL,
                    needs_review_count INTEGER,
                    total_cookies INTEGER,
                    schema_version INTEGER NOT NULL DEFAULT 1,
                    payload_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_cookie_binding_time ON cookie_audits(binding_id, assessed_at DESC);

                CREATE TABLE IF NOT EXISTS trusted_keys (
                    key_id TEXT PRIMARY KEY,
                    public_key_hex TEXT UNIQUE NOT NULL,
                    algorithm TEXT NOT NULL DEFAULT 'Ed25519',
                    label TEXT NOT NULL,
                    trusted_from REAL NOT NULL,
                    revoked_at REAL,
                    is_current INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value_json TEXT NOT NULL,
                    updated_at REAL NOT NULL,
                    updated_by TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS offhost_queue (
                    job_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    item_key TEXT UNIQUE NOT NULL,
                    payload_type TEXT NOT NULL,
                    scope_id TEXT NOT NULL,
                    utc_date TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    state TEXT NOT NULL DEFAULT 'Queued',
                    attempts INTEGER NOT NULL DEFAULT 0,
                    next_attempt_at REAL NOT NULL DEFAULT 0,
                    last_error TEXT,
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_offhost_state_next ON offhost_queue(state, next_attempt_at);

                CREATE TABLE IF NOT EXISTS alert_annotations (
                    case_id TEXT PRIMARY KEY,
                    scope_type TEXT NOT NULL,
                    binding_id TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'New',
                    notes_json TEXT NOT NULL DEFAULT '[]',
                    audit_json TEXT NOT NULL DEFAULT '[]',
                    updated_at REAL NOT NULL
                );
                """
            )
            cur.execute(
                "INSERT OR REPLACE INTO meta(key, value) VALUES('schema_version', ?)",
                (str(SCHEMA_VERSION),),
            )
            # Migrate existing DBs safely if telemetry_suspended column is absent
            cols = [r["name"] for r in self._conn.execute("PRAGMA table_info(principals)").fetchall()]
            if "telemetry_suspended" not in cols:
                self._conn.execute("ALTER TABLE principals ADD COLUMN telemetry_suspended INTEGER NOT NULL DEFAULT 0")
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ── Principals & Sessions ────────────────────────────────────────────────

    def count_principals(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) AS c FROM principals WHERE is_active = 1").fetchone()
            return int(row["c"]) if row else 0

    def create_principal(
        self,
        principal_id: str,
        username: str,
        masked_label: str,
        role: str,
        password_hash: Optional[str] = None,
        password_salt: Optional[str] = None,
        windows_sid: Optional[str] = None,
        device_authorized: bool = False,
    ) -> dict[str, Any]:
        now = time.time()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO principals(
                    principal_id, username, masked_label, role, windows_sid,
                    password_hash, password_salt, device_authorized, is_active, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
                """,
                (
                    principal_id,
                    username.lower().strip(),
                    masked_label,
                    role,
                    windows_sid,
                    password_hash,
                    password_salt,
                    1 if device_authorized else 0,
                    now,
                ),
            )
            self._conn.commit()
        return self.get_principal_by_id(principal_id)  # type: ignore

    def get_principal_by_username(self, username: str) -> Optional[dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM principals WHERE lower(username) = lower(?) AND is_active = 1",
                (username.strip(),),
            ).fetchone()
            return dict(row) if row else None

    def get_principal_by_sid(self, windows_sid: str) -> Optional[dict[str, Any]]:
        if not windows_sid:
            return None
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM principals WHERE windows_sid = ? AND is_active = 1",
                (windows_sid,),
            ).fetchone()
            return dict(row) if row else None

    def get_principal_by_id(self, principal_id: str) -> Optional[dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM principals WHERE principal_id = ?",
                (principal_id,),
            ).fetchone()
            return dict(row) if row else None

    def save_session(
        self,
        session_id: str,
        principal_id: str,
        role: str,
        expires_at: float,
        windows_sid: Optional[str] = None,
    ) -> dict[str, Any]:
        now = time.time()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO sessions(session_id, principal_id, windows_sid, role, created_at, expires_at, revoked)
                VALUES (?, ?, ?, ?, ?, ?, 0)
                """,
                (session_id, principal_id, windows_sid, role, now, expires_at),
            )
            self._conn.commit()
        return {
            "session_id": session_id,
            "principal_id": principal_id,
            "windows_sid": windows_sid,
            "role": role,
            "created_at": now,
            "expires_at": expires_at,
        }

    def get_valid_session(self, session_id: str) -> Optional[dict[str, Any]]:
        if not session_id:
            return None
        now = time.time()
        with self._lock:
            row = self._conn.execute(
                """
                SELECT s.*, p.username, p.masked_label, p.device_authorized, p.is_active
                FROM sessions s
                JOIN principals p ON p.principal_id = s.principal_id
                WHERE s.session_id = ? AND s.revoked = 0 AND p.is_active = 1
                """,
                (session_id,),
            ).fetchone()
            if not row:
                return None
            if float(row["expires_at"]) < now:
                self._conn.execute("UPDATE sessions SET revoked = 1 WHERE session_id = ?", (session_id,))
                self._conn.commit()
                return None
            return dict(row)

    def set_principal_telemetry_suspended(self, principal_id: str, suspended: bool) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE principals SET telemetry_suspended = ? WHERE principal_id = ?",
                (1 if suspended else 0, principal_id),
            )
            self._conn.commit()

    def revoke_session(self, session_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute("UPDATE sessions SET revoked = 1 WHERE session_id = ?", (session_id,))
            self._conn.commit()
            return cur.rowcount > 0

    def revoke_sessions_for_principal(self, principal_id: str) -> int:
        with self._lock:
            cur = self._conn.execute("UPDATE sessions SET revoked = 1 WHERE principal_id = ?", (principal_id,))
            self._conn.commit()
            return cur.rowcount

    # ── Pairing Challenges & Bindings ────────────────────────────────────────

    def create_challenge(
        self,
        challenge_id: str,
        principal_id: str,
        browser_name: str,
        extension_id: str,
        code_hash: str,
        salt: str,
        ttl_seconds: int = 120,
    ) -> dict[str, Any]:
        now = time.time()
        exp = now + ttl_seconds
        with self._lock:
            # Invalidate earlier unconsumed challenges for this principal
            self._conn.execute(
                "UPDATE pairing_challenges SET consumed = 1 WHERE principal_id = ? AND consumed = 0",
                (principal_id,),
            )
            self._conn.execute(
                """
                INSERT INTO pairing_challenges(
                    challenge_id, principal_id, browser_name, extension_id,
                    code_hash, salt, created_at, expires_at, attempts, max_attempts, confirmed, consumed
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, 5, 1, 0)
                """,
                (challenge_id, principal_id, browser_name, extension_id, code_hash, salt, now, exp),
            )
            self._conn.commit()
        return {
            "challenge_id": challenge_id,
            "principal_id": principal_id,
            "browser_name": browser_name,
            "extension_id": extension_id,
            "expires_at": exp,
        }

    def get_challenge(self, challenge_id: str) -> Optional[dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM pairing_challenges WHERE challenge_id = ?",
                (challenge_id,),
            ).fetchone()
            return dict(row) if row else None

    def increment_challenge_attempt(self, challenge_id: str) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE pairing_challenges SET attempts = attempts + 1 WHERE challenge_id = ?",
                (challenge_id,),
            )
            self._conn.commit()

    def mark_challenge_consumed(self, challenge_id: str) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE pairing_challenges SET consumed = 1 WHERE challenge_id = ?",
                (challenge_id,),
            )
            self._conn.commit()

    def upsert_pairing(
        self,
        binding_id: str,
        principal_id: str,
        masked_principal: str,
        browser_name: str,
        extension_id: str,
        extension_origin: str,
        pair_ref: str,
        credential_hash: str,
        credential_salt: str,
        scopes: dict[str, bool],
    ) -> dict[str, Any]:
        now = time.time()
        with self._lock:
            # Enforce one active browser pairing per principal at a time (or replace prior unrevoked)
            self._conn.execute(
                """
                UPDATE pairings SET state = 'revoked', revoked_at = ?
                WHERE principal_id = ? AND binding_id != ? AND state != 'revoked'
                """,
                (now, principal_id, binding_id),
            )
            self._conn.execute(
                """
                INSERT INTO pairings(
                    binding_id, principal_id, masked_principal, browser_name,
                    extension_id, extension_origin, pair_ref, credential_hash,
                    credential_salt, state, scopes_json, last_heartbeat, last_event_at,
                    created_at, revoked_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'connected', ?, ?, 0, ?, NULL)
                ON CONFLICT(binding_id) DO UPDATE SET
                    masked_principal = excluded.masked_principal,
                    browser_name = excluded.browser_name,
                    extension_id = excluded.extension_id,
                    extension_origin = excluded.extension_origin,
                    pair_ref = excluded.pair_ref,
                    credential_hash = excluded.credential_hash,
                    credential_salt = excluded.credential_salt,
                    state = 'connected',
                    scopes_json = excluded.scopes_json,
                    last_heartbeat = excluded.last_heartbeat,
                    revoked_at = NULL
                """,
                (
                    binding_id,
                    principal_id,
                    masked_principal,
                    browser_name,
                    extension_id,
                    extension_origin,
                    pair_ref,
                    credential_hash,
                    credential_salt,
                    json.dumps(scopes),
                    now,
                    now,
                ),
            )
            self._conn.commit()
        return self.get_pairing_by_id(binding_id)  # type: ignore

    def get_pairing_by_id(self, binding_id: str) -> Optional[dict[str, Any]]:
        if not binding_id:
            return None
        with self._lock:
            row = self._conn.execute("SELECT * FROM pairings WHERE binding_id = ?", (binding_id,)).fetchone()
            if not row:
                return None
            d = dict(row)
            d["scopes"] = json.loads(d.get("scopes_json") or "{}")
            return d

    def get_active_pairing_for_principal(self, principal_id: str) -> Optional[dict[str, Any]]:
        if not principal_id:
            return None
        with self._lock:
            row = self._conn.execute(
                """
                SELECT * FROM pairings
                WHERE principal_id = ? AND state != 'revoked' AND revoked_at IS NULL
                ORDER BY created_at DESC LIMIT 1
                """,
                (principal_id,),
            ).fetchone()
            if not row:
                return None
            d = dict(row)
            d["scopes"] = json.loads(d.get("scopes_json") or "{}")
            return d

    def touch_pairing_heartbeat(self, binding_id: str, ts: Optional[float] = None, accepted_event: bool = False) -> None:
        now = ts if ts is not None else time.time()
        with self._lock:
            if accepted_event:
                self._conn.execute(
                    "UPDATE pairings SET last_heartbeat = ?, last_event_at = ?, state = 'connected' WHERE binding_id = ? AND state != 'revoked'",
                    (now, now, binding_id),
                )
            else:
                self._conn.execute(
                    "UPDATE pairings SET last_heartbeat = ?, state = 'connected' WHERE binding_id = ? AND state != 'revoked'",
                    (now, binding_id),
                )
            self._conn.commit()

    def set_pairing_state(self, binding_id: str, state: str) -> None:
        with self._lock:
            if state == "revoked":
                self._conn.execute(
                    "UPDATE pairings SET state = 'revoked', revoked_at = ? WHERE binding_id = ?",
                    (time.time(), binding_id),
                )
            else:
                self._conn.execute(
                    "UPDATE pairings SET state = ? WHERE binding_id = ? AND state != 'revoked'",
                    (state, binding_id),
                )
            self._conn.commit()

    # ── Durable Events & Cursor Replay ───────────────────────────────────────

    def insert_event_idempotent(
        self,
        *,
        event_id: str,
        scope_type: str,
        binding_id: str,
        principal_id: str,
        device_id: str,
        source: str,
        event_type: str,
        severity: str,
        origin: str,
        occurred_at: float,
        received_at: float,
        reason: str,
        finding_limits: str,
        payload: dict[str, Any],
        mitre_id: Optional[str] = None,
        mitre_name: Optional[str] = None,
        audit_seq: Optional[int] = None,
    ) -> tuple[int, bool]:
        """Inserts event durably. Returns (stream_cursor, inserted_new)."""
        payload_str = json.dumps(payload, sort_keys=True)
        with self._lock:
            existing = self._conn.execute(
                "SELECT stream_cursor FROM events WHERE scope_type = ? AND binding_id = ? AND event_id = ?",
                (scope_type, binding_id or "", event_id),
            ).fetchone()
            if existing:
                return int(existing["stream_cursor"]), False

            cur = self._conn.execute(
                """
                INSERT INTO events(
                    event_id, scope_type, binding_id, principal_id, device_id,
                    source, event_type, severity, origin, occurred_at, received_at,
                    reason, finding_limits, mitre_id, mitre_name, audit_seq, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    scope_type,
                    binding_id or "",
                    principal_id or "",
                    device_id,
                    source,
                    event_type,
                    severity,
                    origin,
                    occurred_at,
                    received_at,
                    reason,
                    finding_limits,
                    mitre_id,
                    mitre_name,
                    audit_seq,
                    payload_str,
                ),
            )
            self._conn.commit()
            return int(cur.lastrowid), True

    def attach_audit_seq(self, event_id: str, audit_seq: int) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE events SET audit_seq = ? WHERE event_id = ? AND audit_seq IS NULL",
                (audit_seq, event_id),
            )
            self._conn.commit()

    def query_scoped_events(
        self,
        *,
        binding_id: Optional[str],
        include_device: bool,
        after_cursor: int = 0,
        limit: int = 200,
        include_simulated: bool = False,
    ) -> dict[str, Any]:
        """
        Strict DB-level scope filtering. Never mixes another binding's browser events,
        and never returns device events unless include_device=True.
        """
        clauses = ["stream_cursor > ?"]
        params: list[Any] = [after_cursor]

        scope_parts = []
        if binding_id:
            scope_parts.append("(scope_type = 'browser' AND binding_id = ?)")
            params.append(binding_id)
        if include_device:
            scope_parts.append("scope_type IN ('device', 'system')")

        if not scope_parts:
            return {"events": [], "min_cursor": 0, "max_cursor": after_cursor, "gap_detected": False, "has_more": False}

        clauses.append("(" + " OR ".join(scope_parts) + ")")
        if not include_simulated:
            clauses.append("origin != 'validation'")

        where_sql = " AND ".join(clauses)
        with self._lock:
            # Check earliest retained cursor for gap reporting
            min_row = self._conn.execute(
                "SELECT MIN(stream_cursor) AS mn, MAX(stream_cursor) AS mx FROM events"
            ).fetchone()
            min_retained = int(min_row["mn"]) if min_row and min_row["mn"] is not None else 0
            gap_detected = after_cursor > 0 and min_retained > 0 and (after_cursor + 1) < min_retained

            rows = self._conn.execute(
                f"""
                SELECT * FROM events
                WHERE {where_sql}
                ORDER BY stream_cursor ASC
                LIMIT ?
                """,
                (*params, limit + 1),
            ).fetchall()

            has_more = len(rows) > limit
            slice_rows = rows[:limit]
            out = []
            max_cursor = after_cursor
            for r in slice_rows:
                ev = json.loads(r["payload_json"])
                ev["stream_cursor"] = int(r["stream_cursor"])
                ev["audit_seq"] = r["audit_seq"]
                ev["scope_type"] = r["scope_type"]
                ev["origin"] = r["origin"]
                max_cursor = max(max_cursor, int(r["stream_cursor"]))
                out.append(ev)

            return {
                "events": out,
                "min_cursor": min_retained,
                "max_cursor": max_cursor,
                "gap_detected": gap_detected,
                "has_more": has_more,
            }

    def query_latest_scoped_events(
        self,
        *,
        binding_id: Optional[str],
        include_device: bool,
        limit: int = 200,
        include_simulated: bool = False,
    ) -> dict[str, Any]:
        scope_parts = []
        params: list[Any] = []
        if binding_id:
            scope_parts.append("(scope_type = 'browser' AND binding_id = ?)")
            params.append(binding_id)
        if include_device:
            scope_parts.append("scope_type IN ('device', 'system')")

        if not scope_parts:
            return {"events": [], "max_cursor": 0}

        sim_clause = "" if include_simulated else " AND origin != 'validation'"
        sql = f"""
            SELECT * FROM events
            WHERE ({' OR '.join(scope_parts)}){sim_clause}
            ORDER BY stream_cursor DESC
            LIMIT ?
        """
        params.append(limit)
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
            out = []
            max_cursor = 0
            for r in reversed(rows):
                ev = json.loads(r["payload_json"])
                cur = int(r["stream_cursor"])
                ev["stream_cursor"] = cur
                ev["audit_seq"] = r["audit_seq"]
                ev["scope_type"] = r["scope_type"]
                ev["origin"] = r["origin"]
                max_cursor = max(max_cursor, cur)
                out.append(ev)
            return {"events": out, "max_cursor": max_cursor}

    def get_cursor_summary(
        self,
        *,
        binding_id: Optional[str],
        include_device: bool,
    ) -> dict[str, int]:
        scope_parts = []
        params: list[Any] = []
        if binding_id:
            scope_parts.append("(scope_type = 'browser' AND binding_id = ?)")
            params.append(binding_id)
        if include_device:
            scope_parts.append("scope_type IN ('device', 'system')")

        if not scope_parts:
            return {"scoped_count": 0, "min_cursor": 0, "max_cursor": 0}

        sql = f"""
            SELECT COUNT(*) AS cnt, MIN(stream_cursor) AS mn, MAX(stream_cursor) AS mx
            FROM events
            WHERE ({' OR '.join(scope_parts)})
        """
        with self._lock:
            row = self._conn.execute(sql, params).fetchone()
            return {
                "scoped_count": int(row["cnt"] or 0) if row else 0,
                "min_cursor": int(row["mn"] or 0) if row and row["mn"] is not None else 0,
                "max_cursor": int(row["mx"] or 0) if row and row["mx"] is not None else 0,
            }

    def lookup_event_for_scope(
        self,
        event_id: str,
        binding_id: Optional[str],
        include_device: bool,
    ) -> Optional[dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM events WHERE event_id = ? LIMIT 1",
                (event_id,),
            ).fetchone()
            if not row:
                return None
            st = row["scope_type"]
            if st == "browser":
                if not binding_id or row["binding_id"] != binding_id:
                    return None
            elif st in ("device", "system"):
                if not include_device:
                    return None
            ev = json.loads(row["payload_json"])
            ev["stream_cursor"] = int(row["stream_cursor"])
            ev["audit_seq"] = row["audit_seq"]
            ev["scope_type"] = st
            return ev

    # ── Cookie Audits ────────────────────────────────────────────────────────

    def insert_cookie_audit(self, binding_id: str, audit: dict[str, Any]) -> int:
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO cookie_audits(
                    binding_id, domain, assessed_at, coverage,
                    needs_review_count, total_cookies, schema_version, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    binding_id,
                    str(audit.get("domain") or ""),
                    float(audit.get("assessed_at") or time.time()),
                    str(audit.get("coverage") or "Limited coverage"),
                    audit.get("needs_review_count"),
                    audit.get("total"),
                    int(audit.get("schema_version") or 1),
                    json.dumps(audit, sort_keys=True),
                ),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def get_latest_cookie_audits(self, binding_id: str, limit: int = 10) -> list[dict[str, Any]]:
        if not binding_id:
            return []
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT c1.payload_json FROM cookie_audits c1
                INNER JOIN (
                    SELECT domain, MAX(assessed_at) AS max_ts
                    FROM cookie_audits
                    WHERE binding_id = ?
                    GROUP BY domain
                ) c2 ON c1.domain = c2.domain AND c1.assessed_at = c2.max_ts
                WHERE c1.binding_id = ?
                ORDER BY c1.assessed_at DESC
                LIMIT ?
                """,
                (binding_id, binding_id, limit),
            ).fetchall()
            return [json.loads(r["payload_json"]) for r in rows]

    # ── Trusted Public Keys ──────────────────────────────────────────────────

    def register_trusted_key(self, public_key_hex: str, label: str = "Service Signing Key", is_current: bool = True) -> None:
        key_id = public_key_hex[:16]
        now = time.time()
        with self._lock:
            if is_current:
                self._conn.execute("UPDATE trusted_keys SET is_current = 0 WHERE is_current = 1")
            self._conn.execute(
                """
                INSERT INTO trusted_keys(key_id, public_key_hex, algorithm, label, trusted_from, is_current)
                VALUES (?, ?, 'Ed25519', ?, ?, ?)
                ON CONFLICT(public_key_hex) DO UPDATE SET
                    is_current = MAX(trusted_keys.is_current, excluded.is_current),
                    label = excluded.label
                """,
                (key_id, public_key_hex, label, now, 1 if is_current else 0),
            )
            self._conn.commit()

    def is_key_trusted(self, public_key_hex: str) -> dict[str, Any]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM trusted_keys WHERE public_key_hex = ?",
                (public_key_hex,),
            ).fetchone()
            if not row:
                return {"trusted": False, "reason": "Unknown or self-supplied signer key (not in host trusted key history)"}
            if row["revoked_at"] is not None:
                return {"trusted": False, "reason": "Signer key was revoked"}
            return {
                "trusted": True,
                "label": row["label"],
                "is_current": bool(row["is_current"]),
                "trusted_from": row["trusted_from"],
            }

    # ── Settings & Durable Off-Host Queue ────────────────────────────────────

    def set_setting(self, key: str, value: Any, actor: str) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO settings(key, value_json, updated_at, updated_by)
                VALUES (?, ?, ?, ?)
                """,
                (key, json.dumps(value), time.time(), actor),
            )
            self._conn.commit()

    def get_setting(self, key: str, default: Any = None) -> Any:
        with self._lock:
            row = self._conn.execute("SELECT value_json FROM settings WHERE key = ?", (key,)).fetchone()
            if not row:
                return default
            return json.loads(row["value_json"])

    def enqueue_offhost_job(self, item_key: str, payload_type: str, scope_id: str, utc_date: str, payload: dict[str, Any]) -> None:
        now = time.time()
        with self._lock:
            self._conn.execute(
                """
                INSERT OR IGNORE INTO offhost_queue(
                    item_key, payload_type, scope_id, utc_date, payload_json,
                    state, attempts, next_attempt_at, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, 'Queued', 0, ?, ?, ?)
                """,
                (item_key, payload_type, scope_id, utc_date, json.dumps(payload, sort_keys=True), now, now, now),
            )
            self._conn.commit()

    def list_due_offhost_jobs(self, limit: int = 20) -> list[dict[str, Any]]:
        now = time.time()
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM offhost_queue
                WHERE state IN ('Queued', 'Failed') AND next_attempt_at <= ?
                ORDER BY job_id ASC LIMIT ?
                """,
                (now, limit),
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["payload"] = json.loads(d["payload_json"])
                out.append(d)
            return out

    def update_offhost_job(self, job_id: int, state: str, attempts: int, next_attempt_at: float, last_error: Optional[str] = None) -> None:
        with self._lock:
            self._conn.execute(
                """
                UPDATE offhost_queue
                SET state = ?, attempts = ?, next_attempt_at = ?, last_error = ?, updated_at = ?
                WHERE job_id = ?
                """,
                (state, attempts, next_attempt_at, last_error, time.time(), job_id),
            )
            self._conn.commit()

    def offhost_queue_stats(self) -> dict[str, int]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT state, COUNT(*) AS c FROM offhost_queue GROUP BY state"
            ).fetchall()
            counts = {r["state"]: int(r["c"]) for r in rows}
            return counts

    def reset_offhost_states_on_destination_change(self) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE offhost_queue SET state = 'Queued', attempts = 0, next_attempt_at = ?, last_error = NULL WHERE state != 'Independently verified'",
                (time.time(),),
            )
            self._conn.commit()

    # ── Durable Alert & Incident Investigation Annotations ────────────────────

    def get_event_scope(self, event_id: str) -> Optional[dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT event_id, scope_type, binding_id FROM events WHERE event_id = ? LIMIT 1",
                (event_id,),
            ).fetchone()
            return dict(row) if row else None

    def upsert_annotation(
        self,
        case_id: str,
        scope_type: str,
        binding_id: str = "",
        status: Optional[str] = None,
        note_text: Optional[str] = None,
        author: str = "Analyst",
    ) -> dict[str, Any]:
        now = time.time()
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM alert_annotations WHERE case_id = ?",
                (case_id,),
            ).fetchone()
            if row:
                cur_status = row["status"]
                notes = json.loads(row["notes_json"])
                audit = json.loads(row["audit_json"])
            else:
                cur_status = "New"
                notes = []
                audit = []

            if status and status in ("New", "Open", "Investigating", "Resolved", "False Positive"):
                if cur_status != status:
                    audit.append({
                        "timestamp": now,
                        "user": author,
                        "action": "STATUS_CHANGED",
                        "details": f"{cur_status} -> {status}",
                    })
                    cur_status = status

            if note_text and str(note_text).strip():
                clean_note = str(note_text).strip()
                notes.append({"timestamp": now, "author": author, "text": clean_note})
                audit.append({
                    "timestamp": now,
                    "user": author,
                    "action": "NOTE_ADDED",
                    "details": clean_note[:160],
                })

            self._conn.execute(
                """
                INSERT INTO alert_annotations (case_id, scope_type, binding_id, status, notes_json, audit_json, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(case_id) DO UPDATE SET
                    status = excluded.status,
                    notes_json = excluded.notes_json,
                    audit_json = excluded.audit_json,
                    updated_at = excluded.updated_at
                """,
                (case_id, scope_type, binding_id or "", cur_status, json.dumps(notes), json.dumps(audit), now),
            )
            self._conn.commit()
            return {
                "incident_id": case_id,
                "case_id": case_id,
                "scope_type": scope_type,
                "binding_id": binding_id or "",
                "status": cur_status,
                "notes": notes,
                "audit_history": audit,
                "updated_at": now,
            }

    def list_annotations(self, *, binding_id: Optional[str], include_device: bool) -> list[dict[str, Any]]:
        clauses = []
        params: list[Any] = []
        if binding_id:
            clauses.append("(scope_type = 'browser' AND binding_id = ?)")
            params.append(binding_id)
        if include_device:
            clauses.append("scope_type IN ('device', 'system')")
        if not clauses:
            return []
        where_sql = " OR ".join(clauses)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM alert_annotations WHERE {where_sql} ORDER BY updated_at DESC",
                params,
            ).fetchall()
            out = []
            for r in rows:
                out.append({
                    "incident_id": r["case_id"],
                    "case_id": r["case_id"],
                    "scope_type": r["scope_type"],
                    "binding_id": r["binding_id"],
                    "status": r["status"],
                    "notes": json.loads(r["notes_json"]),
                    "audit_history": json.loads(r["audit_json"]),
                    "updated_at": r["updated_at"],
                })
            return out
