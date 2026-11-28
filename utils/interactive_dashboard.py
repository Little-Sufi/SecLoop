#!/usr/bin/env python3
"""SecLoop Interactive CLI Dashboard — Full Terminal Security Operations Console."""
from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "utils"))

from utils.ai_error_fixer import AIErrorFixer
from utils.ai_provider import AIProviderManager
from utils.cvss import score_finding
from utils.lab_validation import is_lab_target
from utils.report_generator import ReportGenerator

RESET = "\033[0m"
BOLD = "\033[1m"
CYAN = "\033[36m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
RED = "\033[31m"
BLUE = "\033[34m"
DIM = "\033[2m"


class InteractiveDashboard:
    """Interactive Terminal Dashboard for SecLoop (zero external TUI dependency required)."""

    def __init__(self):
        self.base_dir = ROOT
        self.config_path = self.base_dir / "config.yaml"
        self.findings_path = self.base_dir / "output" / "findings.json"
        self.ai_manager = AIProviderManager(timeout=1.5)
        self.last_findings = self._load_cached_findings()

    def _load_cached_findings(self):
        if self.findings_path.is_file():
            try:
                return json.loads(self.findings_path.read_text(encoding="utf-8"))
            except Exception:
                pass
        return []

    def load_config(self) -> dict:
        if self.config_path.is_file():
            return yaml.safe_load(self.config_path.read_text(encoding="utf-8")) or {}
        return {}

    def get_active_target(self) -> str:
        targets = self.load_config().get("targets", [])
        return targets[0] if targets else "http://127.0.0.1:8080/?xss=test&id=1&file=index.html"

    def render_banner(self):
        target = self.get_active_target()
        ok, _ = is_lab_target(target)
        scope_badge = f"{GREEN}ALLOWED_LAB{RESET}" if ok else f"{RED}OUT_OF_SCOPE{RESET}"
        providers = self.ai_manager.discover_all()
        ai_label = f"{GREEN}{providers[0].provider}/{providers[0].model}{RESET}" if providers else f"{YELLOW}Offline Regex Diagnostics{RESET}"

        print(f"\n{CYAN}{BOLD}" + "=" * 78 + f"{RESET}")
        print(f"{CYAN}{BOLD}  SECLOOP CLI DASHBOARD  |  OWASP TOP 10:2025  |  CVSS v3.1  |  DYNAMIC AI{RESET}")
        print(f"{CYAN}{BOLD}" + "=" * 78 + f"{RESET}")
        print(f"  {BOLD}Active Target:{RESET} {YELLOW}{target}{RESET}  [{scope_badge}]")
        print(f"  {BOLD}Active LLM:{RESET}    {ai_label}  ({len(providers)} provider(s) detected)")
        print(f"  {BOLD}Findings:{RESET}      {len(self.last_findings)} cached finding(s)")
        print(f"{BLUE}" + "-" * 78 + f"{RESET}")
        print(f"  {BOLD}1.{RESET} Run Full Authorized Pipeline (Crawl + XSS/SQLi/LFI/Headers + API/CORS + SSRF + OWASP 2025)")
        print(f"  {BOLD}2.{RESET} Crawl & Map Same-Origin Endpoints/Forms (LabEndpointCrawler)")
        print(f"  {BOLD}3.{RESET} Inspect Findings Table (Severity + CVSS v3.1 Vector + Verified Evidence)")
        print(f"  {BOLD}4.{RESET} AI Provider Auto-Discovery & Remediation Triage")
        print(f"  {BOLD}5.{RESET} Change Target URL / Add Lab Allowlist Entry")
        print(f"  {BOLD}6.{RESET} Export CVSS v3.1 HTML & Markdown Reports")
        print(f"  {BOLD}7.{RESET} Run Live Self-Test Against Built-In Vulnerable Lab")
        print(f"  {BOLD}0.{RESET} {RED}Exit{RESET}")
        print(f"{CYAN}" + "=" * 78 + f"{RESET}")

    def run_full_scan(self, target: str):
        from main import run_cli_scan
        findings = run_cli_scan(target, output_dir=self.base_dir / "output")
        self.last_findings = findings
        self.findings_path.parent.mkdir(parents=True, exist_ok=True)
        self.findings_path.write_text(json.dumps(findings, indent=2, default=str), encoding="utf-8")
        return findings

    def show_findings_table(self):
        if not self.last_findings:
            print(f"{YELLOW}[*] No findings cached yet. Run Option 1 or Option 7 first.{RESET}")
            return
        print(f"\n{BOLD}{'IDX':<4} {'SEVERITY':<10} {'CVSS':<6} {'CATEGORY / TYPE':<36} {'PARAMETER / URL'}{RESET}")
        print("-" * 92)
        for i, f in enumerate(self.last_findings, 1):
            sc, vec, rat = score_finding(f)
            sev = f.get("severity", rat)
            name = (f.get("title") or f.get("vuln_type") or "Finding")[:34]
            loc = f.get("parameter") or f.get("url") or f.get("header") or "-"
            print(f"{i:<4} {sev:<10} {sc:<6.1f} {name:<36} {str(loc)[:40]}")

    def show_ai_menu(self):
        providers = self.ai_manager.discover_all()
        print(f"\n{BOLD}Discovered AI Providers ({len(providers)}):{RESET}")
        for idx, p in enumerate(providers, 1):
            print(f"  {idx}. [{p.kind.upper()}] {p.provider} -> {CYAN}{p.model}{RESET} ({p.status}) @ {p.endpoint}")
        if not providers:
            print(f"  {YELLOW}No local Ollama/LM Studio/vLLM or GEMINI/OPENAI/ANTHROPIC/GROQ keys detected.{RESET}")
            return
        if self.last_findings:
            ans = input("\nAsk active AI for developer remediation summary on finding #1? [y/N]: ").strip().lower()
            if ans == "y":
                fixer = AIErrorFixer(timeout=4.0)
                res = fixer.summarize_finding(self.last_findings[0])
                if res:
                    print(f"\n{GREEN}[{res['provider']}/{res['model']}]{RESET}\n{res['text']}")
                else:
                    print(f"{RED}Provider timed out or returned no text.{RESET}")

    def update_target_menu(self):
        new_t = input(f"Enter lab target URL (current: {self.get_active_target()}): ").strip()
        if not new_t:
            return
        ok, reason = is_lab_target(new_t)
        if not ok:
            print(f"{RED}[!] Blocked by lab scope guard: {reason}{RESET}")
            return
        cfg = self.load_config()
        cfg["targets"] = [new_t]
        self.config_path.write_text(yaml.safe_dump(cfg, sort_keys=False), encoding="utf-8")
        print(f"{GREEN}[+] Updated active target to {new_t}{RESET}")

    def run_self_test_lab(self):
        from http.server import HTTPServer
        import socket
        import threading
        from test_lab.test_lab_server import VulnerableLabHandler

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        srv = HTTPServer(("127.0.0.1", port), VulnerableLabHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            url = f"http://127.0.0.1:{port}/?xss=test&id=1&file=index.html"
            print(f"{CYAN}[*] Built-in Vulnerable Lab started at {url}{RESET}")
            findings = self.run_full_scan(url)
            self.show_findings_table()
            print(f"{GREEN}[+] Verified {len(findings)} live lab findings cleanly.{RESET}")
        finally:
            srv.shutdown()
            srv.server_close()

    def show_main_menu(self):
        while True:
            self.render_banner()
            choice = input(f"{BOLD}SecLoop > {RESET}").strip()
            if choice == "0":
                print("Goodbye.")
                break
            elif choice == "1":
                self.run_full_scan(self.get_active_target())
                self.show_findings_table()
            elif choice == "2":
                from scanners.crawler import LabEndpointCrawler
                res = LabEndpointCrawler(self.get_active_target()).crawl()
                print(json.dumps(res, indent=2))
            elif choice == "3":
                self.show_findings_table()
            elif choice == "4":
                self.show_ai_menu()
            elif choice == "5":
                self.update_target_menu()
            elif choice == "6":
                if self.last_findings:
                    gen = ReportGenerator()
                    print("HTML:", gen.save_report(self.last_findings, output_dir=str(self.base_dir / "output"), format="html"))
                    print("MD:", gen.save_report(self.last_findings, output_dir=str(self.base_dir / "output"), format="markdown"))
                else:
                    print(f"{YELLOW}No findings to export yet.{RESET}")
            elif choice == "7":
                self.run_self_test_lab()
            else:
                print(f"{RED}Invalid selection.{RESET}")
            input(f"\n{DIM}Press Enter to continue...{RESET}")
