#!/usr/bin/env python3
"""SecLoop Main Launcher — CLI Dashboard, Automated OWASP Top 10:2025 Pipeline & Dynamic AI Discovery."""
import argparse
import json
from pathlib import Path
import sys

BASE_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE_DIR))
sys.path.insert(0, str(BASE_DIR / "utils"))


def run_cli_scan(target: str, output_dir: Path = BASE_DIR / "output", crawl: bool = True):
    from scanners.crawler import LabEndpointCrawler
    from scanners.custom_api_cors_scanner import CustomAPISecurityScanner
    from scanners.custom_header_scanner import CustomHeaderScanner
    from scanners.custom_sqli_scanner import CustomSQLiScanner
    from scanners.custom_ssrf_scanner import CustomRedirectSSRFScanner
    from scanners.custom_traversal_scanner import CustomTraversalScanner
    from scanners.custom_xss_scanner import CustomXSSScanner
    from scanners.secret_leak_scanner import CustomSecretExposureScanner
    from scripts.owasp_top10_scanner import OWASPTop10Scanner
    from utils.report_generator import ReportGenerator

    base = target.split("?")[0].rstrip("/")
    scan_urls = [target]
    if crawl:
        crawl_res = LabEndpointCrawler(base, max_pages=15).crawl()
        for u in crawl_res.get("urls", []):
            if u not in scan_urls:
                scan_urls.append(u)

    findings = []
    for cls in (
        CustomXSSScanner,
        CustomSQLiScanner,
        CustomTraversalScanner,
        CustomHeaderScanner,
        CustomAPISecurityScanner,
        CustomRedirectSSRFScanner,
        CustomSecretExposureScanner,
    ):
        findings.extend(cls(target).run(scan_urls[:10]))
    findings.extend(OWASPTop10Scanner(base).run_all_scans())

    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "findings.json").write_text(json.dumps(findings, indent=2, default=str), encoding="utf-8")
    gen = ReportGenerator()
    html_p = gen.save_report(findings, output_dir=str(output_dir), format="html")
    md_p = gen.save_report(findings, output_dir=str(output_dir), format="markdown")
    print(f"\n[+] Scan complete across {len(scan_urls)} URL(s): {len(findings)} findings")
    print(f"[+] HTML Report: {html_p}")
    print(f"[+] Markdown Report: {md_p}")
    return findings


def main():
    parser = argparse.ArgumentParser(description="SecLoop CLI Dashboard & OWASP Top 10:2025 Security Pipeline")
    parser.add_argument("--scan", help="Run full crawler + scanners + OWASP 2025 directly against authorized target URL")
    parser.add_argument("--posture", help="Run non-intrusive read-only HTTP security posture audit on any URL")
    parser.add_argument("--lab-test", action="store_true", help="Run automated self-test against built-in vulnerable lab and exit")
    parser.add_argument("--ai-status", action="store_true", help="Auto-detect active local and cloud LLM providers")
    args = parser.parse_args()

    if args.ai_status:
        from utils.ai_provider import AIProviderManager
        providers = [p.to_dict() for p in AIProviderManager().discover_all()]
        print(json.dumps({"discovered_providers": providers}, indent=2))
        return

    if args.posture:
        from scanners.posture_auditor import audit_http_posture
        res = audit_http_posture(args.posture)
        print(json.dumps(res, indent=2))
        return

    if args.scan:
        run_cli_scan(args.scan)
        return

    from interactive_dashboard import InteractiveDashboard
    dashboard = InteractiveDashboard()
    if args.lab_test:
        dashboard.run_self_test_lab()
        return
    dashboard.show_main_menu()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[!] Operation cancelled by user.")
        sys.exit(0)
