"""
policies.py — Organization Domain & Shadow AI Security Policies.

Manages organizational domain whitelists, blacklists, Shadow AI classifications
(Approved, Review Required, Not Approved), and notification display preferences.
"""
from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any, Optional

log = logging.getLogger("cryptoveil.policies")


class PolicyManager:
    """Manages persistent browser security policies and AI domain governance."""

    def __init__(self, data_dir: Path) -> None:
        self.data_dir = data_dir
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.policy_file = self.data_dir / "policies.json"
        self._policies: dict[str, Any] = {}
        self._load()

    def _default_policies(self) -> dict[str, Any]:
        return {
            # Notification Display Modes: "always" | "suspicious_only" | "popup_only"
            "notification_mode": "suspicious_only",
            # Organization Domain Lists
            "approved_domains": [
                "github.com",
                "google.com",
                "microsoft.com",
                "internal.corp",
            ],
            "blocked_domains": [
                "paypa1-secure-verification.top",
                "malicious-phish-portal.xyz",
                "free-crypto-giveaway.ru",
            ],
            # Shadow AI Classifications: "approved" | "review_required" | "not_approved"
            "ai_services": {
                "chatgpt.com": "approved",
                "openai.com": "approved",
                "api.openai.com": "review_required",
                "claude.ai": "approved",
                "anthropic.com": "review_required",
                "gemini.google.com": "approved",
                "deepseek.com": "review_required",
                "huggingface.co": "review_required",
                "midjourney.com": "review_required",
                "unapproved-ai-mirror.top": "not_approved",
            },
            # Heuristic Settings
            "flag_insecure_forms": True,
            "flag_high_risk_tlds": True,
            "high_risk_tlds": [".top", ".xyz", ".ru", ".tk", ".fit", ".rest"],
        }

    def _load(self) -> None:
        if self.policy_file.exists():
            try:
                self._policies = json.loads(self.policy_file.read_text(encoding="utf-8"))
            except Exception as e:
                log.warning("Could not load policies.json: %s", e)
                self._policies = self._default_policies()
        else:
            self._policies = self._default_policies()
            self._save()

    def _save(self) -> None:
        try:
            self.policy_file.write_text(json.dumps(self._policies, indent=2), encoding="utf-8")
        except Exception as e:
            log.warning("Could not persist policies.json: %s", e)

    def get_policies(self) -> dict[str, Any]:
        return dict(self._policies)

    def update_policies(self, new_policies: dict[str, Any]) -> dict[str, Any]:
        for k, v in new_policies.items():
            if k in self._policies:
                self._policies[k] = v
        self._save()
        log.info("Updated organization browser and AI security policies")
        return dict(self._policies)

    def classify_domain(self, domain: str, is_https: bool = True) -> dict[str, Any]:
        """
        Evaluates observable domain indicators and returns structured risk:
        Low, Medium, High, or Unknown. (HTTPS alone does NOT make a site safe).
        """
        dom = domain.lower().strip()
        approved = [d.lower() for d in self._policies.get("approved_domains", [])]
        blocked = [d.lower() for d in self._policies.get("blocked_domains", [])]
        tlds = self._policies.get("high_risk_tlds", [])

        # 1. Explicitly Blocked
        if any(dom == b or dom.endswith(f".{b}") for b in blocked):
            return {
                "domain": dom,
                "risk_level": "High",
                "reasons": ["Domain matches organization blocked blacklist policy."],
                "is_https": is_https,
                "policy_status": "blocked",
            }

        # 2. Explicitly Approved
        if any(dom == a or dom.endswith(f".{a}") for a in approved):
            reasons = ["Domain matches organization approved whitelist."]
            if not is_https:
                reasons.append("Warning: Site is using unencrypted HTTP connection.")
            return {
                "domain": dom,
                "risk_level": "Low" if is_https else "Medium",
                "reasons": reasons,
                "is_https": is_https,
                "policy_status": "approved",
            }

        # 3. High-Risk TLD or Typosquat
        reasons = []
        risk_level = "Unknown"

        if any(dom.endswith(tld) for tld in tlds):
            reasons.append(f"Domain registered on high-risk top-level domain: {dom[dom.rfind('.'):]}")
            risk_level = "Medium"

        if not is_https:
            reasons.append("Connection is unencrypted (HTTP). In-transit modification possible.")
            risk_level = "Medium" if risk_level == "Unknown" else "High"

        if not reasons:
            reasons.append("Domain evaluated against standard observable indicators. No historical reputation.")
            risk_level = "Low" if is_https else "Unknown"

        return {
            "domain": dom,
            "risk_level": risk_level,
            "reasons": reasons,
            "is_https": is_https,
            "policy_status": "unclassified",
        }

    def classify_ai_service(self, hostname: str) -> dict[str, Any]:
        """Classifies access to configured AI services as approved, review_required, or not_approved."""
        h = hostname.lower().strip()
        ai_services = self._policies.get("ai_services", {})

        matched_policy = None
        for service_domain, policy in ai_services.items():
            if h == service_domain or h.endswith(f".{service_domain}"):
                matched_policy = policy
                break

        if not matched_policy:
            return {
                "is_ai_service": False,
                "service_domain": h,
                "policy": "not_applicable",
                "description": "Standard web destination",
            }

        policy_descriptions = {
            "approved": "Organization-approved generative AI service.",
            "review_required": "AI service permitted with data protection review required.",
            "not_approved": "Unapproved AI service. Data exfiltration risk under review.",
        }

        return {
            "is_ai_service": True,
            "service_domain": h,
            "policy": matched_policy,
            "description": policy_descriptions.get(matched_policy, "AI service connection detected."),
        }

    def set_ai_policy(self, domain: str, policy: str) -> None:
        """Sets or updates the governance policy for a specific AI endpoint."""
        if policy not in ("approved", "review_required", "not_approved"):
            raise ValueError(f"Invalid AI policy status: {policy}")
        if "ai_services" not in self._policies:
            self._policies["ai_services"] = {}
        self._policies["ai_services"][domain.lower().strip()] = policy
        self._save()
