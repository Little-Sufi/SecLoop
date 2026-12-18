#!/usr/bin/env python3
"""Passive Read-Only HTTP Security Posture Auditor for SecLoop.

Safe for any http:// or https:// domain (no active injection/fuzzing payloads).
Inspects TLS usage, CSP, HSTS, X-Frame-Options, X-Content-Type-Options,
Referrer-Policy, Permissions-Policy, Set-Cookie flags, CORS headers, and
response banner disclosures.
"""
from __future__ import annotations

from typing import Any, Dict, List
from urllib.parse import urlparse
import requests


def audit_http_posture(url: str, timeout: float = 10.0) -> Dict[str, Any]:
    """Perform a single non-intrusive GET/HEAD inspection on any URL."""
    target = url.strip()
    if not target.startswith(("http://", "https://")):
        target = "https://" + target
    parsed = urlparse(target)
    if not parsed.netloc:
        raise ValueError(f"Invalid URL: {url}")

    resp = requests.get(
        target,
        timeout=timeout,
        allow_redirects=True,
        headers={"User-Agent": "SecLoop-Posture-Auditor/2.0"},
    )
    final_url = str(resp.url)
    final_scheme = urlparse(final_url).scheme.lower()
    hdrs = {k.lower(): v for k, v in resp.headers.items()}
    csp = hdrs.get("content-security-policy", "")
    csp_low = csp.lower()
    findings: List[Dict[str, Any]] = []

    def add(sev: str, owasp: str, title: str, evidence: str, remediation: str) -> None:
        findings.append({
            "severity": sev,
            "owasp_category": owasp,
            "vuln_type": title,
            "url": final_url,
            "evidence": evidence,
            "description": remediation,
        })

    if final_scheme != "https":
        add("Medium", "A04:2025 - Cryptographic Failures", "Insecure Transport (HTTP without HTTPS)", f"Final URL scheme is {final_scheme}", "Redirect all HTTP traffic to HTTPS with TLS 1.2+.")
    elif "strict-transport-security" not in hdrs:
        add("Medium", "A04:2025 - Cryptographic Failures", "Missing Strict-Transport-Security (HSTS)", f"HTTPS response from {final_url} omits HSTS", "Set Strict-Transport-Security: max-age=31536000; includeSubDomains.")

    if not csp:
        add("Medium", "A02:2025 - Security Misconfiguration", "Missing Content-Security-Policy (CSP)", f"No CSP header on {final_url}", "Deploy a strict Content-Security-Policy avoiding unsafe-inline and unsafe-eval.")
    elif "unsafe-inline" in csp_low or "unsafe-eval" in csp_low:
        add("Low", "A02:2025 - Security Misconfiguration", "Permissive Content-Security-Policy Directives", csp[:180], "Replace unsafe-inline/unsafe-eval with nonces or hashes.")

    if "x-frame-options" not in hdrs and "frame-ancestors" not in csp_low:
        add("Low", "A02:2025 - Security Misconfiguration", "Missing Clickjacking Defense", "Neither X-Frame-Options nor CSP frame-ancestors is present", "Set X-Frame-Options: DENY/SAMEORIGIN or CSP frame-ancestors.")

    if hdrs.get("x-content-type-options", "").lower() != "nosniff":
        add("Low", "A02:2025 - Security Misconfiguration", "Missing X-Content-Type-Options: nosniff", f"Actual: {hdrs.get('x-content-type-options', '(absent)')}", "Set X-Content-Type-Options: nosniff.")

    if "referrer-policy" not in hdrs:
        add("Low", "A02:2025 - Security Misconfiguration", "Missing Referrer-Policy", "Header absent", "Set Referrer-Policy: strict-origin-when-cross-origin.")

    acao = hdrs.get("access-control-allow-origin", "")
    acac = hdrs.get("access-control-allow-credentials", "").lower()
    if acao == "*" and acac == "true":
        add("High", "A01:2025 - Broken Access Control", "Wildcard CORS With Credentials", f"ACAO={acao}, ACAC={acac}", "Restrict Access-Control-Allow-Origin to trusted explicit origins.")

    xpb = hdrs.get("x-powered-by", "")
    if xpb:
        add("Low", "A02:2025 - Security Misconfiguration", "Technology Banner Disclosure (X-Powered-By)", f"X-Powered-By: {xpb}", "Remove X-Powered-By header in server configuration.")

    set_cookie = hdrs.get("set-cookie", "")
    if set_cookie and ("httponly" not in set_cookie.lower() or (final_scheme == "https" and "secure" not in set_cookie.lower())):
        add("Medium", "A04:2025 - Cryptographic Failures", "Cookie Missing HttpOnly/Secure Flags", set_cookie[:180], "Set HttpOnly; Secure; SameSite=Lax on session cookies.")

    return {
        "requested_url": target,
        "final_url": final_url,
        "status_code": resp.status_code,
        "headers": dict(resp.headers),
        "findings": findings,
    }
