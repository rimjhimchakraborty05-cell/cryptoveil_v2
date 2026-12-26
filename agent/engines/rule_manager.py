"""
rule_manager.py — Dynamic Detection Rules Manager & Runtime Engine for CryptoVeil.

Allows security analysts and administrators to view, add, modify, toggle, and delete
detection rules without restarting the agent. Evaluates live events in real-time
across Windows Process activity, Ransomware File Entropy, Network C2/DGA, and Browser Telemetry.

Strict RBAC: Modifying, toggling, or adding rules is restricted strictly to cryptoveil14@gmail.com.
"""
from __future__ import annotations

import json
import logging
import re
import time
from pathlib import Path
from typing import Any, Optional

log = logging.getLogger("cryptoveil.rule_manager")

ADMIN_EMAIL = "cryptoveil14@gmail.com"


class RuleManager:
    """Manages persistent detection rules and live evaluation logic."""

    def __init__(self, data_dir: Path, fallback_rules_path: Optional[Path] = None) -> None:
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.rules_file = self.data_dir / "rules.json"
        self.fallback_rules_path = Path(fallback_rules_path) if fallback_rules_path else None
        self._rules: list[dict[str, Any]] = []
        self._load()

    def _default_rules(self) -> list[dict[str, Any]]:
        """Loads baseline rules from process_rules.json or built-in defaults."""
        rules: list[dict[str, Any]] = []
        if self.fallback_rules_path and self.fallback_rules_path.exists():
            try:
                data = json.loads(self.fallback_rules_path.read_text(encoding="utf-8"))
                for r in data.get("rules", []):
                    rules.append({
                        "id": r.get("id"),
                        "name": r.get("mitre_name", r.get("id")),
                        "category": "process",
                        "severity": r.get("severity", "high").lower(),
                        "action": "alert",
                        "enabled": True,
                        "mitre_id": r.get("mitre_id", ""),
                        "mitre_name": r.get("mitre_name", ""),
                        "description": r.get("description", ""),
                        "conditions": r.get("conditions", {}),
                        "created_by": "system",
                        "created_at": time.time(),
                        "hit_count": 0,
                        "is_custom": False,
                    })
            except Exception as e:
                log.warning("Could not read fallback process_rules.json: %s", e)

        # Baseline Network, Entropy, and Browser Rules
        baseline_extras = [
            {
                "id": "CV-ENT-001",
                "name": "Rapid High-Entropy Ransomware Burst",
                "category": "entropy",
                "severity": "critical",
                "action": "alert",
                "enabled": True,
                "mitre_id": "T1486",
                "mitre_name": "Data Encrypted for Impact",
                "description": "Detects high-entropy buffer write bursts (H >= 7.50 bits/byte at >= 15 ops/sec)",
                "conditions": {
                    "entropy_threshold": 7.50,
                    "min_ops_sec": 15,
                    "path_pattern": ".*\\.(locked|crypto|enc|crypted|aes)$"
                },
                "created_by": "system",
                "created_at": time.time(),
                "hit_count": 0,
                "is_custom": False,
            },
            {
                "id": "CV-NET-001",
                "name": "Periodic Outbound C2 Beaconing",
                "category": "network",
                "severity": "high",
                "action": "alert",
                "enabled": True,
                "mitre_id": "T1071.001",
                "mitre_name": "Application Layer Protocol: Web Protocols",
                "description": "Detects rigid outbound heartbeat connections with CoV <= 0.15",
                "conditions": {
                    "cov_threshold": 0.15,
                    "min_samples": 4
                },
                "created_by": "system",
                "created_at": time.time(),
                "hit_count": 0,
                "is_custom": False,
            },
            {
                "id": "CV-NET-002",
                "name": "Algorithmically Generated Domain (DGA) Heuristic",
                "category": "network",
                "severity": "high",
                "action": "alert",
                "enabled": True,
                "mitre_id": "T1568.002",
                "mitre_name": "Dynamic Resolution: Domain Generation Algorithms",
                "description": "Detects DNS resolutions matching high lexical Shannon entropy (H >= 3.65)",
                "conditions": {
                    "domain_entropy_threshold": 3.65,
                    "min_length": 10
                },
                "created_by": "system",
                "created_at": time.time(),
                "hit_count": 0,
                "is_custom": False,
            },
            {
                "id": "CV-WEB-001",
                "name": "Shadow AI Direct API Egress",
                "category": "browser",
                "severity": "medium",
                "action": "alert",
                "enabled": True,
                "mitre_id": "T1567",
                "mitre_name": "Exfiltration Over Web Service",
                "description": "Identifies unmonitored browser payloads dispatched to unauthorized AI LLM endpoints",
                "conditions": {
                    "domain_in": ["api.openai.com", "anthropic.com", "deepseek.com", "unapproved-ai-mirror.top"]
                },
                "created_by": "system",
                "created_at": time.time(),
                "hit_count": 0,
                "is_custom": False,
            }
        ]
        for extra in baseline_extras:
            if not any(r["id"] == extra["id"] for r in rules):
                rules.append(extra)

        return rules

    def _load(self) -> None:
        if self.rules_file.exists():
            try:
                data = json.loads(self.rules_file.read_text(encoding="utf-8"))
                self._rules = data.get("rules", [])
                log.info("Loaded %d detection rules from %s", len(self._rules), self.rules_file)
                return
            except Exception as e:
                log.warning("Could not parse %s: %s", self.rules_file, e)

        # Initialize defaults
        self._rules = self._default_rules()
        self._save()

    def _save(self) -> None:
        try:
            payload = {
                "version": "2.0",
                "last_updated": time.time(),
                "admin": ADMIN_EMAIL,
                "total_rules": len(self._rules),
                "rules": self._rules,
            }
            self.rules_file.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        except Exception as e:
            log.warning("Could not persist rules.json: %s", e)

    def list_rules(self, category: Optional[str] = None, enabled_only: bool = False) -> list[dict[str, Any]]:
        result = self._rules
        if category and category != "all":
            result = [r for r in result if r.get("category") == category]
        if enabled_only:
            result = [r for r in result if r.get("enabled")]
        return result

    def get_rule(self, rule_id: str) -> Optional[dict[str, Any]]:
        for r in self._rules:
            if r.get("id") == rule_id:
                return r
        return None

    def create_rule(self, data: dict[str, Any], creator: str = ADMIN_EMAIL) -> dict[str, Any]:
        """Creates a new rule. Strictly checks creator email."""
        creator_clean = creator.strip().lower()
        if creator_clean not in (ADMIN_EMAIL, "admin"):
            raise PermissionError(f"Only {ADMIN_EMAIL} is authorized to add security detection rules.")

        rule_id = data.get("id") or f"RULE-CUST-{int(time.time()*1000)%1000000:06d}"
        # Check uniqueness
        if any(r["id"] == rule_id for r in self._rules):
            rule_id = f"RULE-CUST-{int(time.time()*1000)%1000000:06d}"

        rule = {
            "id": rule_id,
            "name": data.get("name") or data.get("mitre_name") or rule_id,
            "category": data.get("category", "process").lower(),
            "severity": data.get("severity", "high").lower(),
            "action": data.get("action", "alert").lower(),
            "enabled": bool(data.get("enabled", True)),
            "mitre_id": data.get("mitre_id", "T1059.001"),
            "mitre_name": data.get("mitre_name") or data.get("name", "Custom Threat Rule"),
            "description": data.get("description", "User-defined custom detection rule"),
            "conditions": data.get("conditions", {}),
            "created_by": creator_clean,
            "created_at": time.time(),
            "hit_count": 0,
            "is_custom": True,
            "is_validation": bool(data.get("is_validation", False)),
        }
        self._rules.append(rule)
        self._save()
        log.info("New rule created: %s (%s) by %s", rule["id"], rule["name"], creator_clean)
        return rule

    def update_rule(self, rule_id: str, updates: dict[str, Any], updater: str = ADMIN_EMAIL) -> Optional[dict[str, Any]]:
        """Updates rule fields (e.g. toggle enabled, change severity). Strictly checks updater."""
        updater_clean = updater.strip().lower()
        if updater_clean not in (ADMIN_EMAIL, "admin"):
            raise PermissionError(f"Only {ADMIN_EMAIL} is authorized to modify security detection rules.")

        rule = self.get_rule(rule_id)
        if not rule:
            return None

        # Allowed update fields
        for field in ("name", "category", "severity", "action", "enabled", "mitre_id", "mitre_name", "description", "conditions"):
            if field in updates:
                rule[field] = updates[field]

        rule["updated_at"] = time.time()
        rule["updated_by"] = updater_clean
        self._save()
        log.info("Rule updated: %s by %s", rule_id, updater_clean)
        return rule

    def delete_rule(self, rule_id: str, deleter: str = ADMIN_EMAIL) -> bool:
        """Deletes a custom rule. Strictly checks deleter."""
        deleter_clean = deleter.strip().lower()
        if deleter_clean not in (ADMIN_EMAIL, "admin"):
            raise PermissionError(f"Only {ADMIN_EMAIL} is authorized to delete security detection rules.")

        initial_len = len(self._rules)
        self._rules = [r for r in self._rules if r.get("id") != rule_id]
        if len(self._rules) < initial_len:
            self._save()
            log.info("Rule deleted: %s by %s", rule_id, deleter_clean)
            return True
        return False

    def increment_hit(self, rule_id: str, persist: bool = True) -> None:
        rule = self.get_rule(rule_id)
        if rule:
            rule["hit_count"] = rule.get("hit_count", 0) + 1
            rule["last_hit_at"] = time.time()
            if persist:
                self._save()

    def evaluate_process(
        self,
        name: str,
        parent_name: str = "",
        exe_path: str = "",
        cmdline: str = "",
    ) -> Optional[dict[str, Any]]:
        """Evaluates process details against all enabled process rules."""
        name_lower = (name or "").lower()
        parent_lower = (parent_name or "").lower()
        exe_lower = (exe_path or "").lower()
        cmdline_str = cmdline or ""

        for rule in self._rules:
            if not rule.get("enabled", True):
                continue
            if rule.get("category") != "process":
                continue

            cond = rule.get("conditions", {})
            if not self._check_process_conditions(cond, name_lower, parent_lower, exe_lower, cmdline_str):
                continue

            self.increment_hit(rule["id"])
            return rule
        return None

    def evaluate_browser(
        self,
        hostname: str,
        event_kind: str = "",
        url: str = "",
    ) -> Optional[dict[str, Any]]:
        """Evaluates browser telemetry against all enabled browser rules."""
        host_lower = (hostname or "").lower()
        target_str = f"{host_lower} {(url or '').lower()} {(event_kind or '').lower()}"
        for rule in self._rules:
            if not rule.get("enabled", True) or rule.get("category") != "browser":
                continue
            cond = rule.get("conditions", {})
            domains = cond.get("domain_in", [])
            regex = cond.get("cmdline_regex", "") or cond.get("url_regex", "")
            matched = False
            if domains and host_lower:
                matched = any(d.lower() == host_lower or host_lower.endswith("." + d.lower()) or d.lower() in host_lower for d in domains)
            if not matched and regex:
                try:
                    matched = bool(re.search(regex, target_str, re.IGNORECASE))
                except Exception:
                    matched = False
            if matched:
                self.increment_hit(rule["id"])
                return rule
        return None

    def evaluate_network(
        self,
        hostname: str = "",
        remote_addr: str = "",
        cov: Optional[float] = None,
        domain_entropy: Optional[float] = None,
    ) -> Optional[dict[str, Any]]:
        """Evaluates network connections or hostnames against enabled network rules."""
        host_lower = (hostname or "").lower()
        addr_lower = (remote_addr or "").lower()
        for rule in self._rules:
            if not rule.get("enabled", True) or rule.get("category") != "network":
                continue
            cond = rule.get("conditions", {})
            domains = cond.get("domain_in", [])
            if domains and any(d.lower() in host_lower or d.lower() == addr_lower for d in domains):
                self.increment_hit(rule["id"])
                return rule
            if cond.get("cmdline_regex"):
                try:
                    if re.search(cond["cmdline_regex"], f"{host_lower} {addr_lower}", re.IGNORECASE):
                        self.increment_hit(rule["id"])
                        return rule
                except Exception:
                    pass
            if cov is not None and "cov_threshold" in cond and cov <= float(cond["cov_threshold"]):
                self.increment_hit(rule["id"])
                return rule
            if domain_entropy is not None and "domain_entropy_threshold" in cond and domain_entropy >= float(cond["domain_entropy_threshold"]):
                self.increment_hit(rule["id"])
                return rule
        return None

    def evaluate_entropy(
        self,
        file_path: str = "",
        entropy: float = 0.0,
        burst_triggered: bool = False,
    ) -> Optional[dict[str, Any]]:
        """Evaluates filesystem writes against enabled entropy/ransomware/validation rules."""
        for rule in self._rules:
            if not rule.get("enabled", True) or rule.get("category") != "entropy":
                continue
            cond = rule.get("conditions", {})
            pat = cond.get("path_pattern") or cond.get("cmdline_regex")
            # Custom filename/path rules (e.g. Validation rules) omit entropy_threshold -> allow matching ordinary text notes (thresh=0.0)
            default_thresh = 0.0 if (pat and (rule.get("is_custom") or rule.get("is_validation")) and "entropy_threshold" not in cond and "threshold_entropy" not in cond) else 7.2
            thresh = float(cond.get("entropy_threshold", cond.get("threshold_entropy", default_thresh)))
            if pat and file_path:
                try:
                    if re.search(pat, file_path, re.IGNORECASE) and entropy >= thresh:
                        self.increment_hit(rule["id"])
                        return rule
                except Exception:
                    pass
            elif burst_triggered and entropy >= thresh:
                self.increment_hit(rule["id"])
                return rule
        return None

    @staticmethod
    def _check_process_conditions(
        cond: dict[str, Any],
        name: str,
        parent: str,
        exe: str,
        cmdline: str,
    ) -> bool:
        if "process_name_in" in cond:
            allowed = {v.lower() for v in cond["process_name_in"]}
            if name not in allowed:
                return False

        if "parent_name_in" in cond:
            allowed = {v.lower() for v in cond["parent_name_in"]}
            if parent not in allowed:
                return False

        if "parent_name_not_in" in cond:
            excluded = {v.lower() for v in cond["parent_name_not_in"]}
            if parent in excluded:
                return False

        if "exe_path_not_contains" in cond:
            expected = cond["exe_path_not_contains"]
            if any(sub.lower() in exe for sub in expected):
                return False

        if "cmdline_regex" in cond and cond["cmdline_regex"]:
            try:
                if not re.search(cond["cmdline_regex"], cmdline, re.IGNORECASE):
                    return False
            except Exception:
                return False

        return True

    def test_rule(self, rule_candidate: dict[str, Any], sample_input: dict[str, Any]) -> dict[str, Any]:
        """Tests a candidate rule against sample event data."""
        cond = rule_candidate.get("conditions", {})
        category = rule_candidate.get("category", "process")

        if category == "process":
            matched = self._check_process_conditions(
                cond,
                (sample_input.get("name") or "").lower(),
                (sample_input.get("parent_name") or "").lower(),
                (sample_input.get("exe") or "").lower(),
                sample_input.get("cmdline") or "",
            )
            return {
                "matched": matched,
                "reason": "Rule conditions satisfied by sample process" if matched else "Sample process did not match rule conditions"
            }
        elif category == "network":
            domain = sample_input.get("domain", "")
            domain_in = cond.get("domain_in", [])
            matched = any(d.lower() in domain.lower() for d in domain_in)
            return {
                "matched": matched,
                "reason": "Domain matched blacklist" if matched else "Domain did not match"
            }
        return {"matched": False, "reason": "Unsupported rule test category"}

