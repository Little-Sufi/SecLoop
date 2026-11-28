#!/usr/bin/env python3
"""Secret Leak, Backup Artifact & Debug Disclosure Scanner for SecLoop (Zero False Positives)."""
from __future__ import annotations

import os
import re
import sys
from datetime import datetime
from typing import Any, Dict, List

import requests

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../utils")))
from lab_validation import require_lab_target

SECRET_SIGNATURES = [
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "Critical"),
    ("Private Key Material", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "Critical"),
    ("GitHub Personal Access Token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "Critical"),
    ("Google Cloud API Key Pattern", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "High"),
    ("Hardcoded Password/Token Assignment", re.compile(r'(?i)(?:db_password|api_secret|jwt_secret)\s*[:=]\s*["\'][^"\']{6,}["\']'), "High"),
]


class CustomSecretExposureScanner:
    """Inspects page/API bodies and backup files for real leaked credentials or debug dumps."""

    def __init__(self, target: str):
        self.target = target.rstrip("/")
        require_lab_target(self.target)
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": "SecLoop-Secret-Scanner/2.0"})

    def run(self, urls: List[str]) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        seen_keys = set()

        for u in urls[:25]:
            require_lab_target(u)
            try:
                resp = self.session.get(u, timeout=5)
                if resp.status_code != 200 or not resp.text:
                    continue
                for label, pattern, sev in SECRET_SIGNATURES:
                    m = pattern.search(resp.text)
                    if m and (u, label) not in seen_keys:
                        seen_keys.add((u, label))
                        snippet = m.group(0)[:12] + "...[redacted]"
                        findings.append({
                            "vuln_type": f"Exposed {label}",
                            "owasp_category": "A02:2025 - Security Misconfiguration",
                            "severity": sev,
                            "url": u,
                            "evidence": f"Matched signature ({label}): {snippet}",
                            "description": f"Endpoint returned sensitive secret pattern ({label}) in plaintext response.",
                            "timestamp": datetime.now().isoformat(),
                        })
            except Exception:
                continue

        base = urls[0].split("?")[0].rstrip("/") if urls else self.target
        for backup in ("/.env.bak", "/config.php.bak", "/backup.sql", "/.DS_Store"):
            try:
                r = self.session.get(f"{base}{backup}", timeout=4, allow_redirects=False)
                if r.status_code == 200 and len(r.content) > 25 and "not found" not in r.text.lower():
                    ctrl = self.session.get(f"{base}/missing_{os.urandom(3).hex()}", timeout=4, allow_redirects=False)
                    if ctrl.status_code != 200 or len(ctrl.content) != len(r.content):
                        findings.append({
                            "vuln_type": f"Exposed Sensitive Artifact: {backup}",
                            "owasp_category": "A02:2025 - Security Misconfiguration",
                            "severity": "High",
                            "url": f"{base}{backup}",
                            "evidence": f"HTTP 200 ({len(r.content)} bytes) vs control {ctrl.status_code}",
                            "description": f"Backup/configuration file {backup} is downloadable.",
                            "timestamp": datetime.now().isoformat(),
                        })
            except Exception:
                continue

        return findings
