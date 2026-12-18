#!/usr/bin/env python3
# SECLOOP REPORT GENERATOR - WITH CVSS v3.1 SCORING
# WARNING: LAB-ONLY USE!
import html
import json
import os
from datetime import datetime
from typing import List, Dict, Any
import yaml

from utils.cvss import score_finding


class ReportGenerator:
    def __init__(self, config_path: str = None):
        self.base_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        if not config_path:
            config_path = os.path.join(self.base_dir, "config.yaml")
        self.config = {}
        if os.path.exists(config_path):
            with open(config_path, "r", encoding="utf-8") as f:
                self.config = yaml.safe_load(f) or {}
        self.timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    def normalize_finding(self, finding: Dict[str, Any]) -> Dict[str, Any]:
        """Normalize findings and attach official CVSS v3.1 score and vector."""
        severity = str(finding.get("severity", "Low")).title()
        title = finding.get("title") or finding.get("vuln_type") or "Untitled Finding"
        url = finding.get("url", "N/A")
        parameter = finding.get("parameter")
        header = finding.get("header")

        if "evidence" in finding and finding["evidence"]:
            evidence = str(finding["evidence"])
        else:
            evidence_parts = [f"URL: {url}"]
            if parameter:
                evidence_parts.append(f"Parameter: {parameter}")
            if header:
                evidence_parts.append(f"Header: {header}")
            if finding.get("payload"):
                evidence_parts.append(f"Payload: {finding['payload']}")
            if finding.get("actual"):
                evidence_parts.append(f"Actual: {finding['actual']}")
            evidence = "\n".join(evidence_parts)

        verification_steps = finding.get("verification_steps") or [f"Review scanner evidence for {title} at {url}."]
        if parameter and not finding.get("verification_steps"):
            verification_steps.append(f"Repeat the request with the {parameter} input.")
        if header and not finding.get("verification_steps"):
            verification_steps.append(f"Inspect the {header} response header.")

        normalized = {
            "owasp_category": finding.get("owasp_category", "SecLoop Scanner Finding"),
            "title": title,
            "description": finding.get("description", "No description provided."),
            "severity": severity,
            "evidence": evidence,
            "verification_steps": verification_steps,
        }
        cvss_score, cvss_vector, cvss_rating = score_finding({**finding, **normalized})
        normalized["cvss_score"] = finding.get("cvss_score", cvss_score)
        normalized["cvss_vector"] = finding.get("cvss_vector", cvss_vector)
        normalized["severity"] = finding.get("severity", cvss_rating).title()
        return normalized

    def load_findings(self, vuln_dir: str = None) -> List[Dict]:
        findings = []
        if not vuln_dir:
            vuln_dir = os.path.join(self.base_dir, "02-Vuln-Assessment")

        owasp_file = os.path.join(self.base_dir, "scripts", "owasp_top10_findings.json")
        if os.path.exists(owasp_file):
            try:
                with open(owasp_file, "r", encoding="utf-8") as f:
                    owasp_findings = json.load(f)
                    findings.extend(self.normalize_finding(item) for item in owasp_findings)
            except Exception:
                pass
        custom_findings_file = os.path.join(self.base_dir, "output", "findings.json")
        if os.path.exists(custom_findings_file):
            try:
                with open(custom_findings_file, "r", encoding="utf-8") as f:
                    custom_findings = json.load(f)
                    findings.extend(self.normalize_finding(item) for item in custom_findings)
            except Exception:
                pass
        if os.path.exists(vuln_dir):
            for filename in os.listdir(vuln_dir):
                if filename.endswith(".txt") or filename.endswith(".md"):
                    try:
                        filepath = os.path.join(vuln_dir, filename)
                        with open(filepath, "r", encoding="utf-8") as f:
                            findings.append(self.normalize_finding({
                                "owasp_category": "Misc",
                                "title": filename.replace(".txt", "").replace(".md", ""),
                                "description": f.read().strip(),
                                "severity": "High" if "critical" in filename.lower() or "high" in filename.lower() else
                                             "Medium" if "medium" in filename.lower() else "Low",
                                "evidence": f"File source: {filename}",
                                "verification_steps": ["Verify contents of file in vuln assessment folder"],
                            }))
                    except Exception:
                        pass
        return findings

    def generate_html(self, findings: List[Dict]) -> str:
        norm = [self.normalize_finding(f) for f in findings]
        report_config = self.config.get("report", {})
        cards = "".join([f"""
    <div class="finding {html.escape(f['severity'].lower())}">
        <h3>{html.escape(str(f['title']))} <span class="severity sev-{html.escape(f['severity'].lower())}">{html.escape(f['severity'].upper())} (CVSS {html.escape(str(f['cvss_score']))})</span></h3>
        <p><strong>OWASP Category:</strong> {html.escape(str(f['owasp_category']))} | <strong>Vector:</strong> <code>{html.escape(str(f['cvss_vector']))}</code></p>
        <p><strong>Description:</strong> {html.escape(str(f['description']))}</p>
        <p><strong>Evidence:</strong></p>
        <pre>{html.escape(str(f['evidence']))}</pre>
        <div class="verification">
            <p><strong>Verification Steps:</strong></p>
            <ol>{''.join([f'<li>{html.escape(str(step))}</li>' for step in f.get('verification_steps', [])])}</ol>
        </div>
    </div>""" for f in norm])
        return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>SecLoop Security Report - {self.timestamp}</title>
    <style>
        body {{ font-family: Arial, sans-serif; max-width: 1000px; margin: 0 auto; padding: 20px; }}
        h1 {{ color: #0f172a; border-bottom: 2px solid #0284c7; padding-bottom: 10px; }}
        .finding {{ border: 1px solid #ddd; margin: 15px 0; padding: 15px; border-radius: 6px; }}
        .critical {{ border-left: 5px solid #e74c3c; }}
        .high {{ border-left: 5px solid #e67e22; }}
        .medium {{ border-left: 5px solid #f1c40f; }}
        .low {{ border-left: 5px solid #2ecc71; }}
        .severity {{ font-weight: bold; padding: 3px 8px; border-radius: 3px; display: inline-block; }}
        .sev-critical {{ background: #e74c3c; color: white; }}
        .sev-high {{ background: #e67e22; color: white; }}
        .sev-medium {{ background: #f1c40f; color: black; }}
        .sev-low {{ background: #2ecc71; color: white; }}
        .verification {{ background: #f1f5f9; padding: 10px; border-radius: 4px; margin-top: 10px; }}
        pre {{ white-space: pre-wrap; word-wrap: break-word; }}
        .summary {{ background: #f8fafc; padding: 15px; border-radius: 6px; margin-bottom: 20px; }}
    </style>
</head>
<body>
    <h1>SecLoop Security Assessment Report - {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}</h1>
    <div class="summary">
        <p><strong>Target:</strong> {self.config.get('targets', ['Not specified'])[0]}</p>
        <p><strong>Researcher:</strong> {report_config.get('researcher_name', self.config.get('researcher_name', 'Amar Sufiyan KC'))}</p>
        <p><strong>Total Verified Findings:</strong> {len(norm)}</p>
    </div>
    <h2>Verified Findings</h2>
    {cards}
</body>
</html>"""

    def generate_markdown(self, findings: List[Dict]) -> str:
        norm = [self.normalize_finding(f) for f in findings]
        report_config = self.config.get("report", {})
        md = f"# SecLoop Security Assessment Report - {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n"
        md += "## Summary\n\n"
        md += f"- **Target:** {self.config.get('targets', ['Not specified'])[0]}\n"
        md += f"- **Researcher:** {report_config.get('researcher_name', self.config.get('researcher_name', 'Amar Sufiyan KC'))}\n"
        md += f"- **Total Verified Findings:** {len(norm)}\n\n"
        md += "## Findings\n\n"
        for f in norm:
            md += f"### {f['title']} ({f['severity']} — CVSS v3.1: {f['cvss_score']})\n\n"
            md += f"- **OWASP Category:** {f['owasp_category']}\n"
            md += f"- **CVSS v3.1 Vector:** `{f['cvss_vector']}`\n\n"
            md += f"**Description:** {f['description']}\n\n"
            md += f"**Evidence:**\n```\n{f['evidence']}\n```\n\n"
            md += "**Verification Steps:**\n"
            for step in f.get("verification_steps", []):
                md += f"1. {step}\n"
            md += "\n---\n"
        return md

    def save_report(self, findings: List[Dict], output_dir: str = None, format: str = "html"):
        if not output_dir:
            output_dir = os.path.join(self.base_dir, "output")
        os.makedirs(output_dir, exist_ok=True)
        ext = "md" if format in ("md", "markdown") else format
        filename = f"secloop_report_{self.timestamp}.{ext}"
        filepath = os.path.join(output_dir, filename)
        if format == "html":
            content = self.generate_html(findings)
        elif format in ("md", "markdown"):
            content = self.generate_markdown(findings)
        else:
            raise ValueError(f"Unsupported format: {format}")
        with open(filepath, "w", encoding="utf-8") as f:
            f.write(content)
        print(f"[+] {format.upper()} report saved to {filepath}")
        return filepath
