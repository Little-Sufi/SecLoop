#!/usr/bin/env python3
"""API, CORS, GraphQL & OpenAPI Surface Scanner for SecLoop (Authorized Lab Use Only)."""
import os
import sys
from datetime import datetime
from typing import Any, Dict, List

import requests

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../utils")))
from lab_validation import require_lab_target


class CustomAPISecurityScanner:
    """Checks CORS reflection, exposed OpenAPI/Swagger specs, and GraphQL introspection."""

    def __init__(self, target: str):
        self.target = target.rstrip("/")
        require_lab_target(self.target)
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": "SecLoop-API-Scanner/2.0"})

    def run(self, urls: List[str]) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        base = urls[0].split("?")[0].rstrip("/") if urls else self.target
        require_lab_target(base)

        # 1. CORS origin reflection check
        try:
            probe_origin = "https://cors-audit.secloop.invalid"
            r = self.session.get(base, headers={"Origin": probe_origin}, timeout=6)
            acao = r.headers.get("Access-Control-Allow-Origin", "")
            acac = r.headers.get("Access-Control-Allow-Credentials", "").lower()
            if acao == probe_origin or (acao == "*" and acac == "true"):
                findings.append({
                    "vuln_type": "CORS Misconfiguration",
                    "owasp_category": "A01:2025 - Broken Access Control",
                    "severity": "High" if acac == "true" else "Medium",
                    "url": base,
                    "evidence": f"Origin={probe_origin} -> ACAO={acao}, ACAC={acac}",
                    "description": "Endpoint reflects arbitrary Origin or exposes credentialed wildcard CORS.",
                    "timestamp": datetime.now().isoformat(),
                })
        except Exception:
            pass

        # 2. Exposed OpenAPI / Swagger schema specs
        for spec_path in ("/swagger.json", "/openapi.json", "/api-docs", "/v3/api-docs"):
            try:
                r = self.session.get(f"{base}{spec_path}", timeout=5)
                if r.status_code == 200 and any(k in r.text for k in ('"openapi"', '"swagger"', '"paths"')):
                    findings.append({
                        "vuln_type": "Exposed API Specification",
                        "owasp_category": "A02:2025 - Security Misconfiguration",
                        "severity": "Low",
                        "url": f"{base}{spec_path}",
                        "evidence": r.text[:240],
                        "description": f"API schema document accessible at {spec_path}.",
                        "timestamp": datetime.now().isoformat(),
                    })
            except Exception:
                pass

        # 3. GraphQL introspection check
        for gql_path in ("/graphql", "/api/graphql"):
            try:
                r = self.session.post(
                    f"{base}{gql_path}",
                    json={"query": "{ __schema { types { name } } }"},
                    timeout=5,
                )
                if r.status_code == 200 and '"__schema"' in r.text:
                    findings.append({
                        "vuln_type": "GraphQL Introspection Enabled",
                        "owasp_category": "A02:2025 - Security Misconfiguration",
                        "severity": "Medium",
                        "url": f"{base}{gql_path}",
                        "evidence": r.text[:240],
                        "description": "GraphQL introspection query returned full schema types.",
                        "timestamp": datetime.now().isoformat(),
                    })
            except Exception:
                pass

        return findings
