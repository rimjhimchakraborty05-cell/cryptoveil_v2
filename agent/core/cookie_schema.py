"""
cookie_schema.py — Shared versioned cookie_audit contract (schema_version=1).

Used identically by the service runtime, audit storage, report generator, and
Native Messaging validation. Strictly excludes raw cookie values and raw cookie
names from persisted/exported structures (only opaque scoped references like
CK-01 are kept in stored records).
"""
from __future__ import annotations

import ipaddress
import time
from typing import Any, Literal, Optional
from urllib.parse import urlparse

from pydantic import BaseModel, Field

COOKIE_AUDIT_SCHEMA_VERSION = 1

# Compact built-in multi-label public suffix set for registrable-domain (eTLD+1)
# comparison (avoids naive last-2-labels mistakes such as .co.uk or .com.au).
MULTI_LABEL_PUBLIC_SUFFIXES = {
    "co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk", "net.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
    "co.in", "net.in", "org.in", "gov.in", "ac.in",
    "com.br", "org.br", "net.br", "gov.br",
    "com.cn", "net.cn", "org.cn", "gov.cn",
    "co.nz", "org.nz", "govt.nz",
    "co.za", "org.za", "gov.za",
    "com.sg", "org.sg", "gov.sg",
    "com.mx", "gob.mx", "org.mx",
    "github.io", "pages.dev", "workers.dev", "appspot.com", "herokuapp.com",
}


def registrable_domain(hostname: str) -> str:
    h = (hostname or "").strip().lower().rstrip(".")
    if not h:
        return ""
    try:
        ipaddress.ip_address(h)
        return h
    except ValueError:
        pass
    parts = [p for p in h.split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    last2 = ".".join(parts[-2:])
    if last2 in MULTI_LABEL_PUBLIC_SUFFIXES and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last2


def sanitize_host(raw: Optional[str]) -> str:
    s = (raw or "").strip()
    if not s:
        return ""
    if "://" in s:
        try:
            return (urlparse(s).hostname or "").lower()
        except Exception:
            pass
    return s.split("/")[0].split("?")[0].split("#")[0].split(":")[0].lower()


def sanitize_path(raw: Optional[str]) -> str:
    p = (raw or "/").split("?")[0].split("#")[0]
    if not p.startswith("/"):
        p = "/" + p
    return p[:96] if len(p) > 96 else p


def normalize_same_site(raw: Optional[str]) -> Literal["Strict", "Lax", "None", "Unspecified", "Unknown"]:
    if raw is None or raw == "":
        return "Unknown"
    val = str(raw).strip().lower()
    if val == "strict":
        return "Strict"
    if val == "lax":
        return "Lax"
    if val in ("none", "no_restriction"):
        return "None"
    if val == "unspecified":
        return "Unspecified"
    return "Unknown"


class CookieFindingMetadata(BaseModel):
    opaque_ref: str
    secure: Optional[bool] = None
    http_only: Optional[bool] = None
    same_site: Literal["Strict", "Lax", "None", "Unspecified", "Unknown"] = "Unknown"
    host_only: Optional[bool] = None
    domain_scope: str = ""
    path_scope: str = "/"
    broad_scope: bool = False
    is_session: Optional[bool] = None
    expires_at: Optional[float] = None
    remaining_seconds: Optional[int] = None
    partitioned: Optional[bool] = None
    prefix_kind: Literal["none", "__Secure-", "__Host-", "__Http-", "__Host-Http-"] = "none"
    prefix_check: str = "Not applicable"
    purpose_hint: Literal["known_sensitive", "preference", "unknown"] = "unknown"
    needs_review: bool = False
    severity: Literal["info", "low", "medium", "high"] = "info"
    rules_triggered: list[str] = Field(default_factory=list)
    reason: str = ""
    possible_impact: str = ""
    remediation: str = ""
    confidence: Literal["high", "medium", "low"] = "high"


class CookieAuditRecord(BaseModel):
    schema_version: int = COOKIE_AUDIT_SCHEMA_VERSION
    domain: str
    assessed_at: float = Field(default_factory=time.time)
    page_is_https: Optional[bool] = None
    coverage: Literal[
        "Verified local coverage",
        "No matching cookies",
        "Limited coverage",
        "Partial coverage",
        "Permission required",
        "Unsupported page",
        "Stale",
        "Disconnected",
    ] = "Limited coverage"
    monitored_context: str = "Active tab"
    snapshot_kind: Literal["snapshot", "change_update"] = "snapshot"
    total: Optional[int] = None
    needs_review_count: Optional[int] = None
    missing_secure_count: Optional[int] = None
    missing_httponly_count: Optional[int] = None
    samesite_counts: Optional[dict[str, int]] = None
    rules_triggered: list[str] = Field(default_factory=list)
    primary_reason: str = ""
    limitations: list[str] = Field(default_factory=list)
    cookies: list[CookieFindingMetadata] = Field(default_factory=list)


def normalize_cookie_audit_payload(raw: dict[str, Any]) -> CookieAuditRecord:
    """
    Validates & normalizes an incoming worker or legacy cookie payload.
    Strips any accidental raw cookie values/names and never fabricates missing fields.
    """
    dom = sanitize_host(raw.get("domain") or raw.get("hostname")) or "unknown"
    page_https = raw.get("page_is_https")
    if page_https is None and isinstance(raw.get("isHttps"), bool):
        page_https = raw["isHttps"]

    raw_items = raw.get("cookies") if isinstance(raw.get("cookies"), list) else []
    sanitized_items: list[CookieFindingMetadata] = []
    seen_rules: set[str] = set()

    for idx, item in enumerate(raw_items[:200]):
        if not isinstance(item, dict):
            continue
        ref = str(item.get("opaque_ref") or item.get("ref") or f"CK-{idx + 1:02d}")
        if not ref.startswith("CK-"):
            ref = f"CK-{idx + 1:02d}"
        meta = CookieFindingMetadata(
            opaque_ref=ref,
            secure=item.get("secure") if isinstance(item.get("secure"), bool) else None,
            http_only=item.get("http_only") if isinstance(item.get("http_only"), bool) else (
                item.get("httpOnly") if isinstance(item.get("httpOnly"), bool) else None
            ),
            same_site=normalize_same_site(item.get("same_site") or item.get("sameSite")),
            host_only=item.get("host_only") if isinstance(item.get("host_only"), bool) else (
                item.get("hostOnly") if isinstance(item.get("hostOnly"), bool) else None
            ),
            domain_scope=sanitize_host(item.get("domain_scope")),
            path_scope=sanitize_path(item.get("path_scope") or item.get("path")),
            broad_scope=bool(item.get("broad_scope", False)),
            is_session=item.get("is_session") if isinstance(item.get("is_session"), bool) else (
                item.get("session") if isinstance(item.get("session"), bool) else None
            ),
            expires_at=item.get("expires_at") if isinstance(item.get("expires_at"), (int, float)) else None,
            remaining_seconds=item.get("remaining_seconds") if isinstance(item.get("remaining_seconds"), int) else None,
            partitioned=item.get("partitioned") if isinstance(item.get("partitioned"), bool) else None,
            prefix_kind=item.get("prefix_kind") if item.get("prefix_kind") in ("none", "__Secure-", "__Host-", "__Http-", "__Host-Http-") else "none",
            prefix_check=str(item.get("prefix_check") or "Not applicable")[:160],
            purpose_hint=item.get("purpose_hint") if item.get("purpose_hint") in ("known_sensitive", "preference", "unknown") else "unknown",
            needs_review=bool(item.get("needs_review", False)),
            severity=item.get("severity") if item.get("severity") in ("info", "low", "medium", "high") else "info",
            rules_triggered=[str(r) for r in (item.get("rules_triggered") or [])[:10]],
            reason=str(item.get("reason") or "")[:320],
            possible_impact=str(item.get("possible_impact") or "")[:240],
            remediation=str(item.get("remediation") or "")[:240],
            confidence=item.get("confidence") if item.get("confidence") in ("high", "medium", "low") else "high",
        )
        for r in meta.rules_triggered:
            seen_rules.add(r)
        sanitized_items.append(meta)

    for r in (raw.get("rules_triggered") or []):
        seen_rules.add(str(r))

    total = raw.get("total")
    if total is None and raw_items:
        total = len(sanitized_items)

    ss_counts = raw.get("samesite_counts")
    if not isinstance(ss_counts, dict):
        ss_counts = None

    cov = raw.get("coverage")
    if cov not in (
        "Verified local coverage",
        "No matching cookies",
        "Limited coverage",
        "Partial coverage",
        "Permission required",
        "Unsupported page",
        "Stale",
        "Disconnected",
    ):
        if total == 0:
            cov = "No matching cookies"
        elif sanitized_items and ss_counts is not None:
            cov = "Verified local coverage"
        else:
            cov = "Limited coverage"

    return CookieAuditRecord(
        domain=dom,
        assessed_at=float(raw.get("assessed_at") or time.time()),
        page_is_https=page_https,
        coverage=cov,
        monitored_context=str(raw.get("monitored_context") or "Active tab")[:120],
        snapshot_kind="change_update" if raw.get("snapshot_kind") == "change_update" else "snapshot",
        total=int(total) if isinstance(total, int) else None,
        needs_review_count=int(raw["needs_review_count"]) if isinstance(raw.get("needs_review_count"), int) else None,
        missing_secure_count=int(raw["missing_secure_count"]) if isinstance(raw.get("missing_secure_count"), int) else None,
        missing_httponly_count=int(raw["missing_httponly_count"]) if isinstance(raw.get("missing_httponly_count"), int) else None,
        samesite_counts=ss_counts,
        rules_triggered=sorted(seen_rules),
        primary_reason=str(raw.get("primary_reason") or raw.get("detection_reason") or "")[:360],
        limitations=[str(x)[:200] for x in (raw.get("limitations") or [])[:8]],
        cookies=sanitized_items,
    )
