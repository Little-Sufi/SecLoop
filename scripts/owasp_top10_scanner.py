#!/usr/bin/env python3
"""OWASP Top 10:2025 Scanner — Baseline-Verified Dynamic Checks (Authorized Lab Use Only)."""
import json
import os
import re
import sys
from datetime import datetime
from typing import Any, Dict, List

import requests
import yaml

if sys.platform == "win32":
    import io
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding="utf-8", errors="replace")

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../utils")))
from lab_validation import require_lab_target


class OWASPTop10Scanner:
    """Authorized lab security scanner aligned with OWASP Top 10:2025 (A01-A10)."""

    def __init__(self, target: str, config: Dict[str, Any] = None):
        self.target = target.rstrip("/")
        require_lab_target(self.target)
        self.config = config or {}
        self.findings: List[Dict[str, Any]] = []
        self.session = requests.Session()
        from utils.settings import settings

        headers_config = settings.get("headers", {})
        user_agent = headers_config.get("user_agent", "SecLoop-OWASP-2025/2.0")
        custom_headers = headers_config.get("custom_headers", {})
        self.session.headers.update({
            "User-Agent": user_agent,
            "Accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8",
        })
        if custom_headers:
            self.session.headers.update(custom_headers)

        proxy_config = settings.get("proxy", {})
        if proxy_config.get("enabled", False):
            self.session.proxies.update({
                "http": proxy_config.get("http", ""),
                "https": proxy_config.get("https", ""),
            })
            self.session.verify = False
            try:
                import urllib3
                urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
            except Exception:
                pass

    def log_finding(
        self,
        category: str,
        title: str,
        description: str,
        severity: str,
        evidence: str,
        verification_steps: List[str],
    ):
        self.findings.append({
            "owasp_category": category,
            "title": title,
            "description": description,
            "severity": severity,
            "evidence": evidence,
            "verification_steps": verification_steps,
            "timestamp": datetime.now().isoformat(),
        })
        print(f"\n[+] [{severity}] {category}: {title}")

    def _safe_get(self, url: str, **kwargs):
        try:
            kwargs.setdefault("timeout", 8)
            return self.session.get(url, **kwargs)
        except Exception:
            return None

    # A01:2025 - Broken Access Control (includes consolidated SSRF & CORS)
    def scan_a01_broken_access_control(self):
        print("\n[*] Scanning A01:2025 Broken Access Control (Access, CORS & SSRF)...")
        sensitive_paths = ["/admin", "/.htaccess", "/.env", "/config.php", "/web.config", "/actuator/env"]
        random_path = f"/nonexistent_{os.urandom(4).hex()}"
        ctrl = self._safe_get(f"{self.target}{random_path}", allow_redirects=False)

        for path in sensitive_paths:
            resp = self._safe_get(f"{self.target}{path}", allow_redirects=False)
            if not resp:
                continue
            if resp.status_code in (200, 301, 302) and len(resp.content) > 0:
                low_text = resp.text.lower()
                if any(ind in low_text for ind in ("404", "not found", "doesn't exist")):
                    continue
                if path in ("/.htaccess", "/.env", "/config.php", "/web.config", "/actuator/env") and ("<html" in low_text or "<!doctype html" in low_text):
                    continue
                if ctrl is None or resp.status_code != ctrl.status_code or len(resp.content) != len(ctrl.content):
                    self.log_finding(
                        "A01:2025 - Broken Access Control",
                        f"Exposed Sensitive Path: {path}",
                        f"Sensitive path {path} is reachable without authorization.",
                        "High",
                        f"Status: {resp.status_code}, Bytes: {len(resp.content)}",
                        [f"GET {path} -> {resp.status_code}", f"Control {random_path} -> {ctrl.status_code if ctrl else 'N/A'}"],
                    )

        # CORS misconfiguration check
        probe_origin = "https://untrusted.secloop.invalid"
        cors_resp = self._safe_get(self.target, headers={"Origin": probe_origin})
        if cors_resp:
            acao = cors_resp.headers.get("Access-Control-Allow-Origin", "")
            acac = cors_resp.headers.get("Access-Control-Allow-Credentials", "").lower()
            if acao == probe_origin or (acao == "*" and acac == "true"):
                self.log_finding(
                    "A01:2025 - Broken Access Control",
                    "Permissive Cross-Origin Resource Sharing (CORS)",
                    "Origin reflection or wildcard credentialed CORS header detected.",
                    "High" if acac == "true" else "Medium",
                    f"ACAO={acao}, ACAC={acac}",
                    [f"Sent Origin: {probe_origin}", f"Received ACAO={acao}, ACAC={acac}"],
                )

        # SSRF probe (consolidated under A01:2025)
        for param in ("url", "target", "endpoint", "proxy", "uri"):
            for payload in ("http://127.0.0.1:22", "http://169.254.169.254/latest/meta-data/"):
                resp = self._safe_get(f"{self.target}?{param}={payload}")
                if not resp:
                    continue
                ctrl_ssrf = self._safe_get(f"{self.target}?{param}=http://invalid_{os.urandom(3).hex()}.invalid")
                if ctrl_ssrf and (resp.status_code != ctrl_ssrf.status_code or len(resp.content) != len(ctrl_ssrf.content)):
                    if any(m in resp.text.lower() for m in ("ami-id", "instance-id", "security-credentials", "openssh")):
                        self.log_finding(
                            "A01:2025 - Broken Access Control",
                            f"Potential SSRF on Parameter: {param}",
                            f"Differential internal/metadata indicators triggered via parameter '{param}'.",
                            "Critical",
                            resp.text[:300],
                            [f"Probe {param}={payload}", "Compared against unresolvable control domain"],
                        )
                        break

    # A02:2025 - Security Misconfiguration (Elevated to #2)
    def scan_a02_security_misconfiguration(self):
        print("\n[*] Scanning A02:2025 Security Misconfiguration...")
        resp = self._safe_get(self.target, verify=False)
        if resp:
            hdrs_low = {k.lower(): v for k, v in resp.headers.items()}
            csp_val = hdrs_low.get("content-security-policy", "").lower()
            for hdr, sev, desc in (
                ("Strict-Transport-Security", "Medium", "HSTS header missing; downgrades possible on HTTPS deployments."),
                ("Content-Security-Policy", "Medium", "CSP header missing; weakens XSS defense-in-depth."),
                ("X-Content-Type-Options", "Low", "X-Content-Type-Options missing; MIME sniffing risk."),
                ("X-Frame-Options", "Low", "X-Frame-Options missing; clickjacking risk."),
            ):
                if hdr == "Strict-Transport-Security" and not self.target.lower().startswith("https://"):
                    continue
                if hdr == "X-Frame-Options" and "frame-ancestors" in csp_val:
                    continue
                if hdr.lower() not in hdrs_low:
                    self.log_finding(
                        "A02:2025 - Security Misconfiguration",
                        f"Missing {hdr} Header",
                        desc,
                        sev,
                        f"Response headers from {self.target} omit {hdr}",
                        [f"GET {self.target} inspected headers"],
                    )

        git_resp = self._safe_get(f"{self.target}/.git/config")
        if git_resp and git_resp.status_code == 200 and "[core]" in git_resp.text:
            self.log_finding(
                "A02:2025 - Security Misconfiguration",
                "Exposed .git/config Repository Metadata",
                "Public .git repository configuration is accessible.",
                "High",
                git_resp.text[:200],
                ["GET /.git/config returned 200 with [core] section"],
            )

        dir_resp = self._safe_get(f"{self.target}/dir_probe_{os.urandom(3).hex()}/")
        if dir_resp and any(k in dir_resp.text.lower() for k in ("index of", "parent directory", "[to parent directory]")):
            self.log_finding(
                "A02:2025 - Security Misconfiguration",
                "Directory Listing Enabled",
                "Web server exposes directory indexes.",
                "Medium",
                dir_resp.text[:200],
                ["Requested probe directory and observed directory listing markers"],
            )

    # A03:2025 - Software Supply Chain Failures (Expanded in 2025)
    def scan_a03_supply_chain_failures(self):
        print("\n[*] Scanning A03:2025 Software Supply Chain Failures...")
        ctrl = self._safe_get(f"{self.target}/nonexistent_{os.urandom(4).hex()}.json", allow_redirects=False)
        manifest_probes = (
            ("/package.json", ('"dependencies"', '"devdependencies"', '"name"')),
            ("/package-lock.json", ('"lockfileversion"', '"packages"', '"dependencies"')),
            ("/requirements.txt", ("==", ">=", "pytest", "requests", "flask", "django")),
            ("/composer.json", ('"require"', '"autoload"', '"name"')),
            ("/.github/workflows", ("workflows", "jobs:", "runs-on:")),
        )
        for mf, markers in manifest_probes:
            resp = self._safe_get(f"{self.target}{mf}", allow_redirects=False)
            if not resp or resp.status_code != 200 or len(resp.content) <= 20:
                continue
            low = resp.text.lower()
            if "<html" in low or "<!doctype html" in low or "not found" in low:
                continue
            if ctrl and resp.status_code == ctrl.status_code and len(resp.content) == len(ctrl.content):
                continue
            if any(marker in low for marker in markers):
                self.log_finding(
                    "A03:2025 - Software Supply Chain Failures",
                    f"Exposed Dependency / Build Manifest: {mf}",
                    f"Publicly accessible {mf} exposes third-party component versions and build metadata.",
                    "Medium",
                    resp.text[:240],
                    [f"GET {mf} -> 200 ({len(resp.content)} bytes)", "Verified manifest markers and non-HTML response"],
                )

        home = self._safe_get(self.target)
        if home:
            ext_scripts = re.findall(r"<script[^>]+src=[\"'](https?://[^\"']+)[\"'][^>]*>", home.text, re.I)
            for tag in re.finditer(r"<script[^>]+src=[\"'](https?://[^\"']+)[\"'][^>]*>", home.text, re.I):
                if "integrity=" not in tag.group(0).lower():
                    self.log_finding(
                        "A03:2025 - Software Supply Chain Failures",
                        "Third-Party Script Loaded Without Subresource Integrity (SRI)",
                        f"External script {tag.group(1)} lacks an SRI 'integrity' hash.",
                        "Low",
                        tag.group(0)[:200],
                        ["Inspected <script src='http...'> tags on landing HTML"],
                    )
                    break

    # A04:2025 - Cryptographic Failures
    def scan_a04_cryptographic_failures(self):
        print("\n[*] Scanning A04:2025 Cryptographic Failures...")
        resp = self._safe_get(self.target, verify=False)
        if resp:
            set_cookies = resp.headers.get("Set-Cookie", "")
            if set_cookies and ("httponly" not in set_cookies.lower() or "samesite" not in set_cookies.lower()):
                self.log_finding(
                    "A04:2025 - Cryptographic Failures",
                    "Session Cookie Missing Security Attributes",
                    "Set-Cookie header omits HttpOnly and/or SameSite attributes.",
                    "Medium",
                    set_cookies[:220],
                    ["Inspected Set-Cookie attributes on HTTP response"],
                )

    # A05:2025 - Injection
    def scan_a05_injection(self):
        print("\n[*] Scanning A05:2025 Injection...")
        sql_payloads = [("' OR 1=1--", "SQL"), ("1 UNION SELECT NULL,NULL--", "SQL")]
        db_errors = (
            "you have an error in your sql syntax",
            "sql syntax",
            "mysql_fetch",
            "sqlite3.operationalerror",
            "unclosed quotation mark",
            "psycopg2.",
            "pg_query()",
            "ora-00",
            "ora-01",
        )
        for param in ("q", "search", "id", "user", "page"):
            for payload, kind in sql_payloads:
                resp = self._safe_get(f"{self.target}?{param}={payload}")
                if not resp:
                    continue
                if any(err in resp.text.lower() for err in db_errors):
                    ctrl = self._safe_get(f"{self.target}?{param}=safe123")
                    if ctrl and not any(err in ctrl.text.lower() for err in db_errors):
                        self.log_finding(
                            "A05:2025 - Injection",
                            f"{kind} Injection Signal on Parameter '{param}'",
                            f"Database error pattern triggered by {payload} but absent on baseline.",
                            "Critical",
                            resp.text[:280],
                            [f"Sent {param}={payload}", f"Compared with {param}=safe123"],
                        )
                        break

    # A06:2025 - Insecure Design
    def scan_a06_insecure_design(self):
        print("\n[*] Scanning A06:2025 Insecure Design...")
        for dp in ("debug=1", "debug=true", "dev=1"):
            resp = self._safe_get(f"{self.target}?{dp}")
            if not resp:
                continue
            if any(k in resp.text.lower() for k in ("stack trace", "traceback", "debug mode")):
                ctrl = self._safe_get(f"{self.target}?safe=1")
                if ctrl and not any(k in ctrl.text.lower() for k in ("stack trace", "traceback", "debug mode")):
                    self.log_finding(
                        "A06:2025 - Insecure Design",
                        f"Debug Toggle Active via Query Flag ({dp})",
                        "Application exposes verbose diagnostics in response to debug query flag.",
                        "Medium",
                        resp.text[:220],
                        [f"Tested ?{dp}", "Compared against ?safe=1 baseline"],
                    )
                    break

    # A07:2025 - Authentication Failures
    def scan_a07_authentication_failures(self):
        print("\n[*] Scanning A07:2025 Authentication Failures...")
        for path in ("/login", "/signin", "/auth", "/admin/login"):
            resp = self._safe_get(f"{self.target}{path}")
            if resp and resp.status_code == 200:
                if re.search(r"type\s*=\s*[\"']password[\"']", resp.text, re.I) and not re.search(
                    r"autocomplete\s*=\s*[\"']off[\"']", resp.text, re.I
                ):
                    self.log_finding(
                        "A07:2025 - Authentication Failures",
                        f"Password Autocomplete Enabled on {path}",
                        "Password field permits browser credential caching.",
                        "Low",
                        f"Password input on {path} lacks autocomplete='off'",
                        [f"GET {path} -> HTML password input check"],
                    )

    # A08:2025 - Software or Data Integrity Failures
    def scan_a08_integrity_failures(self):
        print("\n[*] Scanning A08:2025 Software or Data Integrity Failures...")
        resp = self._safe_get(self.target)
        if resp:
            token_match = re.findall(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*\b", resp.text + str(resp.headers))
            if token_match:
                import base64
                try:
                    hdr_b64 = token_match[0].split(".")[0] + "=="
                    hdr_json = json.loads(base64.urlsafe_b64decode(hdr_b64).decode("utf-8", errors="ignore"))
                    if str(hdr_json.get("alg", "")).lower() == "none":
                        self.log_finding(
                            "A08:2025 - Software or Data Integrity Failures",
                            "Unsigned JWT (alg=none) Detected",
                            "JWT header specifies 'alg: none', bypassing signature verification.",
                            "Critical",
                            str(hdr_json),
                            ["Decoded JWT header in response/cookies"],
                        )
                except Exception:
                    pass

    # A09:2025 - Security Logging and Alerting Failures
    def scan_a09_logging_alerting_failures(self):
        print("\n[*] Scanning A09:2025 Security Logging and Alerting Failures...")
        resp = self._safe_get(f"{self.target}/log_probe_{os.urandom(3).hex()}")
        if resp and not any(h in resp.headers for h in ("X-Request-Id", "X-Correlation-Id", "X-Trace-Id")):
            self.log_finding(
                "A09:2025 - Security Logging and Alerting Failures",
                "Missing Request Correlation Header (X-Request-Id / Trace ID)",
                "Responses omit traceability correlation IDs, hindering security incident correlation.",
                "Info",
                f"Status {resp.status_code}; headers lack X-Request-Id/X-Correlation-Id/X-Trace-Id",
                ["Inspected HTTP headers on unmatched route probe"],
            )

    # A10:2025 - Mishandling of Exceptional Conditions (BRAND NEW IN 2025)
    def scan_a10_exceptional_conditions(self):
        print("\n[*] Scanning A10:2025 Mishandling of Exceptional Conditions...")
        ctrl = self._safe_get(f"{self.target}?id=1")
        malformed_probes = ["?id[]=", "?id=-9999999999999999", "?file=%00"]
        exc_markers = ("traceback (most recent call last)", "unhandled rejection", "fatal error", "nullpointerexception", "errno ")
        for q in malformed_probes:
            resp = self._safe_get(f"{self.target}{q}")
            if not resp:
                continue
            low = resp.text.lower()
            ctrl_low = ctrl.text.lower() if ctrl else ""
            if (resp.status_code >= 500 or any(m in low for m in exc_markers)) and not any(m in ctrl_low for m in exc_markers):
                self.log_finding(
                    "A10:2025 - Mishandling of Exceptional Conditions",
                    f"Unhandled Exception / Stack Trace on Edge Input ({q})",
                    "Edge-case input causes server error or raw exception details without graceful handling.",
                    "High" if resp.status_code >= 500 else "Medium",
                    f"HTTP {resp.status_code}: {resp.text[:250]}",
                    [f"Sent malformed input {q} -> HTTP {resp.status_code}", "Verified baseline ?id=1 clean"],
                )
                break

    def run_all_scans(self) -> List[Dict[str, Any]]:
        self.scan_a01_broken_access_control()
        self.scan_a02_security_misconfiguration()
        self.scan_a03_supply_chain_failures()
        self.scan_a04_cryptographic_failures()
        self.scan_a05_injection()
        self.scan_a06_insecure_design()
        self.scan_a07_authentication_failures()
        self.scan_a08_integrity_failures()
        self.scan_a09_logging_alerting_failures()
        self.scan_a10_exceptional_conditions()
        return self.findings

    def save_findings(self, output_file: str = "owasp_top10_findings.json"):
        if not os.path.isabs(output_file):
            output_file = os.path.join(os.path.dirname(__file__), output_file)
        with open(output_file, "w", encoding="utf-8") as f:
            json.dump(self.findings, f, indent=2)
        print(f"\n[+] Saved {len(self.findings)} verified OWASP Top 10:2025 findings to {output_file}")
        return output_file


def load_target_from_config() -> str:
    config_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "config.yaml"))
    if os.path.exists(config_path):
        with open(config_path, "r", encoding="utf-8") as handle:
            config = yaml.safe_load(handle) or {}
        targets = config.get("targets", [])
        if targets:
            return targets[0]
    return "http://127.0.0.1:8080"


def normalize_target(target: str) -> str:
    target = target.strip()
    if not target.startswith(("http://", "https://")):
        target = f"http://{target}"
    return target


if __name__ == "__main__":
    target = normalize_target(sys.argv[1] if len(sys.argv) >= 2 else load_target_from_config())
    scanner = OWASPTop10Scanner(target)
    scanner.run_all_scans()
    scanner.save_findings()
