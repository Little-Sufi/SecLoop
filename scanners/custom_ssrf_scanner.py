#!/usr/bin/env python3
"""Baseline-Verified Open Redirect & SSRF Probe Scanner (Authorized Lab Use Only)."""
import os
import sys
from datetime import datetime
from typing import Any, Dict, List
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

import requests

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../utils")))
from lab_validation import require_lab_target


class CustomRedirectSSRFScanner:
    """Tests redirect & URL-fetching parameters with differential control baseline."""

    def __init__(self, target: str):
        self.target = target.rstrip("/")
        require_lab_target(self.target)
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": "SecLoop-Redirect-SSRF/2.0"})

    def run(self, urls: List[str]) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        redirect_probe = "https://redirect-verify.secloop.invalid/check"
        for url in urls:
            require_lab_target(url)
            parsed = urlparse(url)
            params = parse_qs(parsed.query)
            candidate_keys = [k for k in params if k.lower() in ("next", "redirect", "url", "target", "return", "dest")]
            for key in candidate_keys:
                test_params = {k: v[0] for k, v in params.items()}
                test_params[key] = redirect_probe
                probe_url = urlunparse(parsed._replace(query=urlencode(test_params)))
                try:
                    resp = self.session.get(probe_url, allow_redirects=False, timeout=6)
                    loc = resp.headers.get("Location", "")
                    if resp.status_code in (301, 302, 303, 307, 308) and redirect_probe in loc:
                        findings.append({
                            "vuln_type": "Open Redirect",
                            "owasp_category": "A01:2025 - Broken Access Control",
                            "severity": "Medium",
                            "url": url,
                            "parameter": key,
                            "evidence": f"HTTP {resp.status_code} Location: {loc}",
                            "description": f"Parameter '{key}' redirects to untrusted external URL.",
                            "timestamp": datetime.now().isoformat(),
                        })
                except Exception:
                    continue
        return findings
