#!/usr/bin/env python3
# Custom-built SQLi Scanner (LAB ONLY)
# STRICTLY FOR AUTHORIZED LAB USE ONLY
import sys
import time
from pathlib import Path
from typing import List, Dict, Any
from urllib.parse import urlparse, urlencode, parse_qs, urlunparse
import requests

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "utils"))
from lab_validation import require_lab_target, pipeline_stop_requested
from utils.constants import BASE_DIR


DEFAULT_ERROR_PAYLOADS = ["' OR '1'='1", "' OR 1=1--", '" OR "1"="1']
DEFAULT_TIME_PAYLOADS = ["1' AND SLEEP(4)--", "1; WAITFOR DELAY '0:0:4'--"]


class CustomSQLiScanner:
    def __init__(self, target: str):
        require_lab_target(target)
        self.target = target
        self.session = requests.Session()
        from utils.settings import settings
        headers_config = settings.get("headers", {})
        user_agent = headers_config.get("user_agent", "SecLoop/1.0")
        custom_headers = headers_config.get("custom_headers", {})
        self.session.headers.update({"User-Agent": user_agent})
        if custom_headers:
            self.session.headers.update(custom_headers)

        proxy_config = settings.get("proxy", {})
        if proxy_config.get("enabled", False):
            self.session.proxies.update({
                "http": proxy_config.get("http", ""),
                "https": proxy_config.get("https", ""),
            })
            self.session.verify = False
        self.findings: List[Dict[str, Any]] = []
        self.error_payloads = self._load_payloads(BASE_DIR / "wordlists" / "sqli_error_payloads.txt") or list(DEFAULT_ERROR_PAYLOADS)
        self.time_payloads = self._load_payloads(BASE_DIR / "wordlists" / "sqli_time_payloads.txt") or list(DEFAULT_TIME_PAYLOADS)

    def _load_payloads(self, filepath: Path) -> List[str]:
        if not filepath.exists():
            return []
        with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
            payloads = [line.strip() for line in f if line.strip() and not line.strip().startswith("#")]
        print(f"[SQLi] Loaded {len(payloads)} SQLi payloads from {filepath}")
        return payloads

    def extract_query_params(self, url: str) -> Dict[str, List[str]]:
        return parse_qs(urlparse(url).query)

    def build_test_url(self, url: str, param: str, payload: str) -> str:
        parsed = urlparse(url)
        params = parse_qs(parsed.query)
        params[param] = [payload]
        return urlunparse((
            parsed.scheme, parsed.netloc, parsed.path, parsed.params,
            urlencode(params, doseq=True), parsed.fragment,
        ))

    def scan_url_error_based(self, url: str, param: str, payload: str) -> bool:
        test_url = self.build_test_url(url, param, payload)
        control_url = self.build_test_url(url, param, "1")
        error_patterns = [
            "sql syntax", "mysql_fetch", "ora-", "postgresql",
            "unclosed quotation mark", "syntax error",
            "warning: mysql", "warning: pg_",
        ]
        try:
            response = self.session.get(test_url, timeout=10, verify=False)
            resp_low = response.text.lower()
            if any(p in resp_low for p in error_patterns):
                ctrl_low = self.session.get(control_url, timeout=10, verify=False).text.lower()
                if not any(p in ctrl_low for p in error_patterns):
                    return True
        except Exception:
            pass
        return False

    def scan_url_time_based(self, url: str, param: str, payload: str) -> bool:
        test_url = self.build_test_url(url, param, payload)
        normal_url = self.build_test_url(url, param, "1")
        try:
            start_normal = time.time()
            self.session.get(normal_url, timeout=15, verify=False)
            time_normal = time.time() - start_normal
            start_test = time.time()
            self.session.get(test_url, timeout=15, verify=False)
            time_test = time.time() - start_test
            if time_test > time_normal + 3:
                # Second confirmation probe to rule out transient network jitter
                start_confirm = time.time()
                self.session.get(test_url, timeout=15, verify=False)
                if (time.time() - start_confirm) > time_normal + 3:
                    return True
        except Exception:
            pass
        return False

    def scan_url(self, url: str) -> List[Dict[str, Any]]:
        findings = []
        params = self.extract_query_params(url)
        if not params:
            print(f"[SQLi] No query parameters to test on {url}")
            return findings
        for param in params:
            print(f"[SQLi] Testing parameter: {param} on {url}")
            for payload in self.error_payloads:
                if pipeline_stop_requested():
                    print("[SQLi] Scan stopped by user request.")
                    return findings
                if self.scan_url_error_based(url, param, payload):
                    findings.append({
                        "vuln_type": "SQL Injection (Error-Based)",
                        "owasp_category": "A03: Injection",
                        "severity": "CRITICAL",
                        "url": self.build_test_url(url, param, payload),
                        "parameter": param,
                        "payload": payload,
                        "description": "Error-based SQLi detected and confirmed against clean baseline control.",
                    })
                    print(f"[SQLi][FOUND] Error-based SQLi in {param}: {payload}")
                    break
            for payload in self.time_payloads:
                if pipeline_stop_requested():
                    print("[SQLi] Scan stopped by user request.")
                    return findings
                if self.scan_url_time_based(url, param, payload):
                    findings.append({
                        "vuln_type": "SQL Injection (Time-Based Blind)",
                        "owasp_category": "A03: Injection",
                        "severity": "CRITICAL",
                        "url": self.build_test_url(url, param, payload),
                        "parameter": param,
                        "payload": payload,
                        "description": "Time-based blind SQLi confirmed via response delay differential.",
                    })
                    print(f"[SQLi][FOUND] Time-based SQLi in {param}: {payload}")
                    break
        return findings

    def run(self, urls: List[str]) -> List[Dict[str, Any]]:
        print(f"[SQLi] Starting SecLoop SQLi scan on {len(urls)} URL(s)...")
        all_findings = []
        for url in urls:
            try:
                all_findings.extend(self.scan_url(url))
            except Exception as e:
                print(f"[SQLi] Failed to scan {url}: {e}")
        self.findings.extend(all_findings)
        return all_findings
