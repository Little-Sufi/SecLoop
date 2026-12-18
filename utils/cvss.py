"""CVSS v3.1 Base Score and Vector Calculator for SecLoop findings."""
import math
from typing import Dict, Tuple

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_AC = {"L": 0.77, "H": 0.44}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.50}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"N": 0.00, "L": 0.22, "H": 0.56}

def _roundup(val: float) -> float:
    return math.ceil(round(val * 100000) / 10000) / 10.0

def compute_cvss_v31_score(metrics: Dict[str, str]) -> Tuple[float, str]:
    """Compute official CVSS v3.1 Base Score and vector string from metric dict."""
    av = metrics.get("AV", "N")
    ac = metrics.get("AC", "L")
    pr = metrics.get("PR", "N")
    ui = metrics.get("UI", "N")
    s = metrics.get("S", "U")
    c = metrics.get("C", "L")
    i = metrics.get("I", "N")
    a = metrics.get("A", "N")

    iss = 1.0 - ((1.0 - _CIA[c]) * (1.0 - _CIA[i]) * (1.0 - _CIA[a]))
    if iss <= 0:
        score = 0.0
    else:
        if s == "U":
            impact = 6.42 * iss
        else:
            impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
        pr_w = _PR_CHANGED[pr] if s == "C" else _PR_UNCHANGED[pr]
        exploitability = 8.22 * _AV[av] * _AC[ac] * pr_w * _UI[ui]
        if impact <= 0:
            score = 0.0
        elif s == "U":
            score = _roundup(min(impact + exploitability, 10.0))
        else:
            score = _roundup(min(1.08 * (impact + exploitability), 10.0))

    vector = f"CVSS:3.1/AV:{av}/AC:{ac}/PR:{pr}/UI:{ui}/S:{s}/C:{c}/I:{i}/A:{a}"
    return score, vector

def score_finding(finding: Dict) -> Tuple[float, str, str]:
    """Derive CVSS v3.1 score, vector, and severity rating for a normalized finding."""
    text = f"{finding.get('title', '')} {finding.get('owasp_category', '')} {finding.get('vuln_type', '')}".lower()
    if "sql" in text or "rce" in text or "command injection" in text:
        metrics = {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "H", "A": "H"}
    elif "ssrf" in text or "lfi" in text or "traversal" in text or "exposed .git" in text or "sensitive path" in text:
        metrics = {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "N", "A": "N"}
    elif "xss" in text:
        metrics = {"AV": "N", "AC": "L", "PR": "N", "UI": "R", "S": "C", "C": "L", "I": "L", "A": "N"}
    elif "cors" in text:
        sev = str(finding.get("severity", "Medium")).lower()
        metrics = {"AV": "N", "AC": "L", "PR": "N", "UI": "R", "S": "U", "C": "H" if sev == "high" else "L", "I": "L", "A": "N"}
    elif "header" in text or "content-security-policy" in text or "clickjacking" in text:
        sev = str(finding.get("severity", "Medium")).lower()
        metrics = {"AV": "N", "AC": "L", "PR": "N", "UI": "R", "S": "U", "C": "L" if sev == "medium" else "N", "I": "L", "A": "N"}
    else:
        sev = str(finding.get("severity", "Low")).lower()
        if sev == "critical":
            metrics = {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "H", "A": "H"}
        elif sev == "high":
            metrics = {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "N", "A": "N"}
        elif sev == "medium":
            metrics = {"AV": "N", "AC": "L", "PR": "N", "UI": "R", "S": "U", "C": "L", "I": "L", "A": "N"}
        else:
            metrics = {"AV": "N", "AC": "H", "PR": "N", "UI": "R", "S": "U", "C": "L", "I": "N", "A": "N"}

    score, vector = compute_cvss_v31_score(metrics)
    if score >= 9.0:
        rating = "Critical"
    elif score >= 7.0:
        rating = "High"
    elif score >= 4.0:
        rating = "Medium"
    elif score > 0.0:
        rating = "Low"
    else:
        rating = "Info"
    return score, vector, rating
