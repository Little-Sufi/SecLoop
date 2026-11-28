<p align="center">
  <img src="docs/assets/secloop-banner.svg" alt="SecLoop Banner" width="100%" />
</p>

# SecLoop — Autonomous Security Testing & Vulnerability Scanner

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python)](https://python.org)
[![Streamlit](https://img.shields.io/badge/GUI-Streamlit-red?logo=streamlit)](https://streamlit.io)
[![CVSS](https://img.shields.io/badge/Scoring-CVSS%20v3.1-06b6d4)](utils/cvss.py)
[![AI Diagnostics](https://img.shields.io/badge/AI-Ollama%20%7C%20Qwen%202.5%20Coder-purple)](utils/ai_error_fixer.py)
[![Web Showcase](https://img.shields.io/badge/Website-Live%20Portal-10b981)](https://little-sufi.github.io/SecLoop/)
[![License](https://img.shields.io/badge/License-MIT-green)](LICENSE)

Created & Maintained by **[Amar Sufiyan KC (@Little-Sufi)](https://github.com/Little-Sufi)**

---

## Executive Overview

**SecLoop** (formerly *Bug-Bounty-Pipeline*) is a multi-threaded, lab-safe web vulnerability assessment pipeline engineered for **baseline-verified detection**, **checkpointed auto-resume**, and **CVSS v3.1 HTML/Markdown reporting**.

> **Strict Safety Guardrail:** Every scanner enforces `require_lab_target()` via `utils/lab_validation.py`, restricting scans by default to `localhost`, private RFC-1918 IPs, and explicit lab domains in `config.yaml`.

---

## Verified Architecture & Capabilities

1. **Custom Differential Scanners (`scanners/`)**
   - `CustomXSSScanner`: Reflected XSS detection verified against a clean baseline control request.
   - `CustomSQLiScanner`: Error-based and time-based blind SQL injection testing with control-response comparison.
   - `CustomTraversalScanner`: Path traversal / LFI verification against system file signatures.
   - `CustomHeaderScanner`: Security header auditing (`CSP`, `HSTS`, `X-Frame-Options`, `X-Content-Type-Options`, `X-XSS-Protection`).
2. **OWASP Top 10 & Recon Pipeline (`scripts/`)**
   - `OWASPTop10Scanner` (`scripts/owasp_top10_scanner.py`): Automated checks across OWASP Top 10 (2021) categories A01–A10 with differential path/response validation.
   - `recon.py`: Unified lab reconnaissance (Amass integration with fallback wordlist generation, directory enumeration, and subdomain takeover checks).
3. **Resilient Orchestration & Local AI Diagnostics**
   - `run-full-pipeline.py`: Multi-threaded `ThreadPoolExecutor` runner with `.pipeline_state.json` checkpointing and auto-resume.
   - `utils/ai_error_fixer.py`: Connects to local **Ollama (`qwen2.5-coder:7b`)** for error diagnosis when running, with deterministic regex auto-remediation (`MissingModule`, `FileNotFound`, `NetworkTimeout`, permissions) as offline fallback.
4. **CVSS v3.1 Scoring & Reporting (`utils/cvss.py`, `utils/report_generator.py`)**
   - Computes official CVSS v3.1 Base Scores and vector strings (`CVSS:3.1/AV:.../AC:.../PR:.../UI:.../S:.../C:.../I:.../A:...`).
   - Exports sanitized **HTML** and **Markdown** reports ready for remediation tracking.
5. **Dual Interfaces & Built-In Vulnerable Lab**
   - **Streamlit Web Dashboard (`app.py`)**: Live log viewer, scanner toggles, lab server launcher, and one-click CVSS v3.1 report downloads.
   - **CLI Console (`main.py`)** & **Vulnerable Test Lab (`test_lab/test_lab_server.py`)** for safe offline validation.
   - **Obsidian Knowledge Base**: Includes `Home.md` and `00-Complete-SecLoop-Guide.md` covering 30 bug bounty vulnerability methodologies.

---

## Quick Start & Testing

```bash
git clone https://github.com/Little-Sufi/SecLoop.git
cd SecLoop
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt

# Run automated end-to-end tests against the built-in vulnerable lab
pytest tests/ -v

# Launch Streamlit dashboard
streamlit run app.py

# Or launch interactive CLI
python3 main.py
```

---

## Legal Disclaimer

**SecLoop** is built strictly for authorized laboratory testing, educational research, and explicit-scope security assessments.
