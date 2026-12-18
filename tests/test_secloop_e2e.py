from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import socket
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "utils"))

from main import run_cli_scan
from scanners.crawler import LabEndpointCrawler
from scanners.custom_api_cors_scanner import CustomAPISecurityScanner
from scanners.custom_header_scanner import CustomHeaderScanner
from scanners.custom_sqli_scanner import CustomSQLiScanner
from scanners.custom_ssrf_scanner import CustomRedirectSSRFScanner
from scanners.custom_traversal_scanner import CustomTraversalScanner
from scanners.custom_xss_scanner import CustomXSSScanner
from scanners.secret_leak_scanner import CustomSecretExposureScanner
from scripts.owasp_top10_scanner import OWASPTop10Scanner
from test_lab.test_lab_server import VulnerableLabHandler
from utils.ai_error_fixer import AIErrorFixer
from utils.ai_provider import AIProviderManager
from utils.cvss import score_finding
from utils.interactive_dashboard import InteractiveDashboard
from utils.lab_validation import is_lab_target
from utils.report_generator import ReportGenerator


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_lab_validation_blocks_external_hosts():
    ok, _ = is_lab_target("https://www.instagram.com")
    assert not ok
    ok_local, _ = is_lab_target("http://127.0.0.1:8080")
    assert ok_local


def test_cvss_scoring_ranges():
    score, vector, rating = score_finding({"vuln_type": "SQL Injection (Error-Based)", "severity": "CRITICAL"})
    assert score >= 9.0
    assert vector.startswith("CVSS:3.1/")
    assert rating == "Critical"


def test_ai_error_fixer_pattern_recovery(tmp_path):
    fixer = AIErrorFixer(ollama_host="http://127.0.0.1:59999", timeout=0.4)
    target_file = tmp_path / "nested_dir" / "missing.txt"
    handled = fixer.try_fix("dummy.py", f"FileNotFoundError: [Errno 2] No such file or directory: '{target_file}'")
    assert handled is True
    assert target_file.parent.exists()


def test_dynamic_ai_provider_discovery_local_and_cloud(monkeypatch):
    class MockOllamaHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/api/ps":
                payload = {"models": [{"name": "deepseek-r1:latest"}]}
            elif self.path == "/api/tags":
                payload = {"models": [{"name": "llama3.2:latest"}, {"name": "deepseek-r1:latest"}]}
            else:
                payload = {}
            body = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            return

    port = _free_port()
    srv = HTTPServer(("127.0.0.1", port), MockOllamaHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        monkeypatch.setenv("OLLAMA_HOST", f"http://127.0.0.1:{port}")
        monkeypatch.setenv("GROQ_API_KEY", "gsk_test_key")
        monkeypatch.setenv("GROQ_MODEL", "llama-3.3-70b-versatile")
        monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")
        monkeypatch.setenv("ANTHROPIC_MODEL", "claude-sonnet-4")
        mgr = AIProviderManager(timeout=1.0)
        all_p = mgr.discover_all()
        providers = {p.provider: p.model for p in all_p}
        assert "ollama" in providers
        assert "groq" in providers and providers["groq"] == "llama-3.3-70b-versatile"
        assert "anthropic" in providers and providers["anthropic"] == "claude-sonnet-4"
        best = mgr.select_best_provider()
        assert best is not None
        assert best.provider == "ollama"
        assert best.model == "deepseek-r1:latest"
    finally:
        srv.shutdown()
        srv.server_close()


def test_zero_hallucination_on_clean_server(tmp_path):
    """Verify scanners and secret detector produce ZERO SQLi/XSS/LFI/Secret hallucinations on a hardened HTTP handler."""
    class CleanHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = b"<html><head><title>Hardened App</title></head><body><h1>Welcome</h1></body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
            self.send_header("Content-Security-Policy", "default-src 'self'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
            self.send_header("X-Request-Id", "req-clean-123")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            return

    port = _free_port()
    srv = HTTPServer(("127.0.0.1", port), CleanHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{port}"
        u = f"{base}/?xss=hello&id=1&file=home"
        assert CustomXSSScanner(u).run([u]) == []
        assert CustomSQLiScanner(u).run([u]) == []
        assert CustomTraversalScanner(u).run([u]) == []
        assert CustomHeaderScanner(u).run([u]) == []
        assert CustomAPISecurityScanner(base).run([u]) == []
        assert CustomSecretExposureScanner(base).run([u]) == []
        # Note: clean handler returns same 200 HTML body for sensitive paths, so differential check suppresses false positives
        owasp = OWASPTop10Scanner(base).run_all_scans()
        assert owasp == [], f"Unexpected false positives on clean server: {owasp}"
    finally:
        srv.shutdown()
        srv.server_close()


def test_crawler_secret_scanner_cli_and_owasp2025_accuracy(tmp_path):
    port = _free_port()
    server = HTTPServer(("127.0.0.1", port), VulnerableLabHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    time.sleep(0.15)
    try:
        base = f"http://127.0.0.1:{port}"
        crawl_res = LabEndpointCrawler(base, max_pages=10).crawl()
        assert crawl_res["pages_crawled"] >= 1
        assert len(crawl_res["urls"]) >= 1

        target_url = f"{base}/?xss=test&id=1&file=index.html"
        findings = run_cli_scan(target_url, output_dir=tmp_path, crawl=True)
        types_seen = {f.get("vuln_type") or f.get("title") for f in findings}
        assert len(findings) >= 5
        assert any(":2025" in f.get("owasp_category", "") for f in findings)
        assert any("XSS" in t or "Cross-Site Scripting" in t for t in types_seen)
        assert any("SQL" in t for t in types_seen)

        # CLI Dashboard instantiation check
        dash = InteractiveDashboard()
        assert dash.get_active_target().startswith("http")
    finally:
        server.shutdown()
        server.server_close()


def test_passive_posture_auditor_local_server():
    from scanners.posture_auditor import audit_http_posture

    class HardenedHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
            self.end_headers()
            self.wfile.write(b"<html><body>hardened</body></html>")

        def log_message(self, format, *args):
            return

    port = _free_port()
    srv = HTTPServer(("127.0.0.1", port), HardenedHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        res = audit_http_posture(f"http://127.0.0.1:{port}/")
        assert res["status_code"] == 200
        vuln_types = {f["vuln_type"] for f in res["findings"]}
        # HTTP transport is noted, but CSP/Clickjacking/nosniff/Referrer-Policy pass cleanly
        assert "Missing Content-Security-Policy (CSP)" not in vuln_types
        assert "Missing Clickjacking Defense" not in vuln_types
        assert "Missing X-Content-Type-Options: nosniff" not in vuln_types
        assert "Missing Referrer-Policy" not in vuln_types
    finally:
        srv.shutdown()
        srv.server_close()
