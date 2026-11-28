#!/usr/bin/env python3
"""SecLoop Main Launcher — Interactive Console, CLI Scanner & AI Auto-Discovery."""
import argparse
import json
import os
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE_DIR))
sys.path.insert(0, str(BASE_DIR / "utils"))


def run_cli_scan(target: str, output_dir: Path = BASE_DIR / "output"):
    from scanners.custom_api_cors_scanner import CustomAPISecurityScanner
    from scanners.custom_header_scanner import CustomHeaderScanner
    from scanners.custom_sqli_scanner import CustomSQLiScanner
    from scanners.custom_ssrf_scanner import CustomRedirectSSRFScanner
    from scanners.custom_traversal_scanner import CustomTraversalScanner
    from scanners.custom_xss_scanner import CustomXSSScanner
    from scripts.owasp_top10_scanner import OWASPTop10Scanner
    from utils.report_generator import ReportGenerator

    base = target.split("?")[0].rstrip("/")
    findings = []
    for cls in (
        CustomXSSScanner,
        CustomSQLiScanner,
        CustomTraversalScanner,
        CustomHeaderScanner,
        CustomAPISecurityScanner,
        CustomRedirectSSRFScanner,
    ):
        findings.extend(cls(target).run([target]))
    findings.extend(OWASPTop10Scanner(base).run_all_scans())

    gen = ReportGenerator()
    html_p = gen.save_report(findings, output_dir=str(output_dir), format="html")
    md_p = gen.save_report(findings, output_dir=str(output_dir), format="markdown")
    print(f"\n[+] Scan complete: {len(findings)} findings")
    print(f"[+] HTML Report: {html_p}")
    print(f"[+] Markdown Report: {md_p}")


def main():
    parser = argparse.ArgumentParser(description="SecLoop Autonomous Security Testing Pipeline (OWASP Top 10:2025)")
    parser.add_argument("--scan", help="Run full authorized lab pipeline directly against target URL")
    parser.add_argument("--ai-status", action="store_true", help="Auto-detect active local Ollama / LM Studio and cloud Gemini / OpenAI / Anthropic providers")
    args = parser.parse_args()

    if args.ai_status:
        from utils.ai_provider import AIProviderManager
        providers = [p.to_dict() for p in AIProviderManager().discover_all()]
        print(json.dumps({"discovered_providers": providers}, indent=2))
        return

    if args.scan:
        run_cli_scan(args.scan)
        return

    from interactive_dashboard import InteractiveDashboard
    dashboard = InteractiveDashboard()
    dashboard.show_main_menu()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[!] Operation cancelled by user.")
        sys.exit(0)
