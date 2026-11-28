<p align="center">
  <img src="docs/assets/secloop-banner.svg" alt="SecLoop Banner" width="100%" />
</p>

# SecLoop — OWASP Top 10:2025 Security Testing & Dynamic AI Triage Pipeline

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python)](https://python.org)
[![OWASP](https://img.shields.io/badge/Standard-OWASP%20Top%2010%3A2025-ef4444)](scripts/owasp_top10_scanner.py)
[![Streamlit](https://img.shields.io/badge/GUI-Streamlit-red?logo=streamlit)](https://streamlit.io)
[![CVSS](https://img.shields.io/badge/Scoring-CVSS%20v3.1-06b6d4)](utils/cvss.py)
[![AI Discovery](https://img.shields.io/badge/AI-Dynamic%20Auto--Discovery-purple)](utils/ai_provider.py)
[![Web Showcase](https://img.shields.io/badge/Website-Live%20Portal-10b981)](https://little-sufi.github.io/SecLoop/)
[![License](https://img.shields.io/badge/License-MIT-green)](LICENSE)

Created & Maintained by **[Amar Sufiyan KC (@Little-Sufi)](https://github.com/Little-Sufi)** | **[Portfolio](https://little-sufi.github.io/)**

---

## Executive Overview

**SecLoop** (formerly *Bug-Bounty-Pipeline*) is a multi-threaded, lab-safe web & API vulnerability assessment framework aligned with **OWASP Top 10:2025**, **CVSS v3.1 base scoring**, **dynamic zero-hardcode AI provider auto-discovery**, and **baseline-verified false-positive filtering**.

> **Strict Safety Guardrail:** Every scanner enforces `require_lab_target()` via `utils/lab_validation.py`, restricting scans by default to `localhost`, private RFC-1918 IPs, and explicit lab domains in `config.yaml`.

---

## Verified Capabilities (Upgraded Edition)

1. **OWASP Top 10:2025 Scanner (`scripts/owasp_top10_scanner.py`)**
   - Updated from 2021 to full **2025 coverage (`A01:2025` – `A10:2025`)**: Broken Access Control (including consolidated SSRF & CORS checks), Security Misconfiguration, Software Supply Chain Failures (manifests & SRI checks), Cryptographic Failures, Injection, Insecure Design, Authentication Failures, Software/Data Integrity Failures (`alg=none` JWT checks), Security Logging/Alerting trace headers, and **A10:2025 Mishandling of Exceptional Conditions** (edge-input stack-trace/fail-open probes).
2. **Differential Vulnerability & API Scanners (`scanners/`)**
   - `CustomXSSScanner`, `CustomSQLiScanner`, `CustomTraversalScanner`, `CustomHeaderScanner`
   - `CustomAPISecurityScanner` (`scanners/custom_api_cors_scanner.py`): CORS Origin reflection, exposed OpenAPI/Swagger documents, and GraphQL introspection checks.
   - `CustomRedirectSSRFScanner` (`scanners/custom_ssrf_scanner.py`): Open redirect and URL parameter probes against control baselines.
3. **Dynamic AI Auto-Discovery — Zero Hardcoded Models (`utils/ai_provider.py`, `utils/ai_error_fixer.py`)**
   - Automatically detects whichever LLM engine you have running or configured at runtime:
     - **Local Ollama** (`GET /api/ps` active VRAM models & `/api/tags` installed models — no hardcoded model name)
     - **OpenAI-Compatible Local Servers** (LM Studio `:1234/v1/models`, vLLM `:8000/v1/models`, `LOCAL_LLM_URL`)
     - **Cloud Providers** when env keys are set (`GEMINI_API_KEY`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`)
   - Deterministic regex auto-remediation runs automatically when no LLM is online.
4. **Resilient Orchestration & CVSS v3.1 Reporting (`run-full-pipeline.py`, `utils/cvss.py`, `utils/report_generator.py`)**
   - Multi-threaded execution with `.pipeline_state.json` checkpoint resume and sanitized HTML/Markdown CVSS v3.1 reports.

---

## Quick Start (Kali / Debian PEP 668 Safe)

```bash
git clone https://github.com/Little-Sufi/SecLoop.git
cd SecLoop
chmod +x run.sh

# Auto-detect active local Ollama / LM Studio or configured Gemini / OpenAI keys
./run.sh --ai-status

# Run full pytest suite against built-in vulnerable test lab
./run.sh --test

# Launch Streamlit dashboard cleanly inside .venv
./run.sh --streamlit
```
