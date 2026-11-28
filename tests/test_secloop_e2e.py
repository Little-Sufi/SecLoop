from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
import socket
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "utils"))

from scanners.custom_api_cors_scanner import CustomAPISecurityScanner
from scanners.custom_header_scanner import CustomHeaderScanner
from scanners.custom_sqli_scanner import CustomSQLiScanner
from scanners.custom_ssrf_scanner import CustomRedirectSSRFScanner
from scanners.custom_traversal_scanner import CustomTraversalScanner
from scanners.custom_xss_scanner import CustomXSSScanner
from scripts.owasp_top10_scanner import OWASPTop10Scanner
from test_lab.test_lab_server import VulnerableLabHandler
from utils.ai_error_fixer import AIErrorFixer
from utils.ai_provider import AIProviderManager
from utils.cvss import score_finding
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


def test_dynamic_ai_provider_discovery_without_hardcoding(monkeypatch):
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
        monkeypatch.delenv("GEMINI_API_KEY", raising=False)
        monkeypatch.delenv("OPENAI_API_KEY", raising=False)
        mgr = AIProviderManager(timeout=1.0)
        discovered = mgr.detect_ollama()
        names = [p.model for p in discovered]
        assert "deepseek-r1:latest" in names
        assert "llama3.2:latest" in names
        best = mgr.select_best_provider()
        assert best is not None
        assert best.model == "deepseek-r1:latest"
    finally:
        srv.shutdown()
        srv.server_close()


def test_secloop_owasp2025_scanners_and_reports(tmp_path):
    port = _free_port()
    server = HTTPServer(("127.0.0.1", port), VulnerableLabHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    time.sleep(0.15)
    try:
        base_url = f"http://127.0.0.1:{port}/?xss=test&id=1&file=index.html"
        xss = CustomXSSScanner(base_url).run([base_url])
        sqli = CustomSQLiScanner(base_url).run([base_url])
        lfi = CustomTraversalScanner(base_url).run([base_url])
        hdr = CustomHeaderScanner(base_url).run([base_url])
        api_res = CustomAPISecurityScanner(f"http://127.0.0.1:{port}").run([base_url])
        ssrf_res = CustomRedirectSSRFScanner(base_url).run([base_url])
        owasp = OWASPTop10Scanner(f"http://127.0.0.1:{port}").run_all_scans()

        assert len(xss) >= 1
        assert len(sqli) >= 1
        assert len(lfi) >= 1
        assert len(hdr) >= 3
        assert len(owasp) >= 1
        assert any(":2025" in f["owasp_category"] for f in owasp)
        assert isinstance(api_res, list)
        assert isinstance(ssrf_res, list)

        all_findings = xss + sqli + lfi + hdr + owasp
        gen = ReportGenerator()
        html_path = Path(gen.save_report(all_findings, output_dir=str(tmp_path), format="html"))
        md_path = Path(gen.save_report(all_findings, output_dir=str(tmp_path), format="markdown"))

        html_txt = html_path.read_text(encoding="utf-8")
        md_txt = md_path.read_text(encoding="utf-8")
        assert "CVSS:3.1/" in html_txt
        assert "SecLoop Security Assessment Report" in html_txt
        assert ":2025" in html_txt
        assert "CVSS v3.1" in md_txt
    finally:
        server.shutdown()
        server.server_close()
