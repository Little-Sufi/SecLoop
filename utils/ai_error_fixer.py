#!/usr/bin/env python3
# SecLoop AI-Powered Error Fixer & Finding Triage (Dynamic AI Discovery + Pattern Engine)
# WARNING: LAB-ONLY AND AUTHORIZED USE ONLY!
import json
import os
import re
import subprocess
import sys
from datetime import datetime
from typing import Any, Dict, Optional

from utils.ai_provider import AIProviderManager


class AIErrorFixer:
    def __init__(self, ollama_host: Optional[str] = None, model: Optional[str] = None, timeout: float = 1.5):
        if ollama_host:
            os.environ["OLLAMA_HOST"] = ollama_host
        self.preferred_model = model or os.environ.get("SECLOOP_AI_MODEL", "")
        self.provider_manager = AIProviderManager(timeout=timeout)
        self.error_patterns = [
            {
                "name": "MissingModule",
                "pattern": r"ModuleNotFoundError: No module named ['\"]([\w.-]+)['\"]",
                "fix": self.fix_missing_module,
            },
            {
                "name": "PermissionDenied",
                "pattern": r"(?i)(permission denied|access denied)",
                "fix": self.fix_permission_denied,
            },
            {
                "name": "MissingGo",
                "pattern": r"(?i)(go: command not found|go not found)",
                "fix": self.fix_missing_go,
            },
            {
                "name": "FileNotFound",
                "pattern": r"(?i)FileNotFoundError: \[Errno 2\] No such file or directory: ['\"](.*?)['\"]",
                "fix": self.fix_file_not_found,
            },
            {
                "name": "NetworkTimeout",
                "pattern": r"(?i)(timeout|connection refused|connection reset)",
                "fix": self.fix_network_timeout,
            },
        ]
        self.fix_history = []

    def diagnose_with_ai(self, script_name: str, error_msg: str) -> Optional[Dict[str, str]]:
        """Query whichever local/cloud AI provider is currently active (never hardcoded)."""
        prompt = (
            f"You are SecLoop's diagnostics assistant. Briefly diagnose this error in {script_name} "
            f"and return a safe remediation step:\n{error_msg[:1200]}"
        )
        return self.provider_manager.generate(prompt, preferred=self.preferred_model or None)

    def summarize_finding(self, finding: Dict[str, Any]) -> Optional[Dict[str, str]]:
        """Generate remediation guidance for a verified security finding using the active AI provider."""
        prompt = (
            "Summarize impact and a concrete developer fix for this verified lab vulnerability:\n"
            f"Title: {finding.get('title') or finding.get('vuln_type')}\n"
            f"Category: {finding.get('owasp_category')}\n"
            f"Severity: {finding.get('severity')}\n"
            f"Evidence: {str(finding.get('evidence', ''))[:600]}"
        )
        return self.provider_manager.generate(prompt, preferred=self.preferred_model or None)

    def load_fix_history(self):
        history_file = ".fix_history.json"
        if os.path.exists(history_file):
            try:
                with open(history_file, "r", encoding="utf-8") as f:
                    self.fix_history = json.load(f)
            except Exception:
                self.fix_history = []

    def save_fix_history(self):
        with open(".fix_history.json", "w", encoding="utf-8") as f:
            json.dump(self.fix_history, f, indent=2)

    def try_fix(self, script_name: str, error_msg: str) -> bool:
        self.load_fix_history()
        print(f"[*] [SecLoop AIErrorFixer] Diagnosing error for {script_name}...")

        ai_diagnosis = self.diagnose_with_ai(script_name, error_msg)
        if ai_diagnosis:
            print(f"[*] [{ai_diagnosis['provider']}/{ai_diagnosis['model']}] Diagnosis: {ai_diagnosis['text'][:240]}")

        for pattern_info in self.error_patterns:
            match = re.search(pattern_info["pattern"], error_msg)
            if match:
                print(f"[*] Detected error: {pattern_info['name']}")
                try:
                    fixed = pattern_info["fix"](script_name, error_msg, match)
                    if fixed:
                        self.fix_history.append({
                            "script": script_name,
                            "error_type": pattern_info["name"],
                            "ai_provider": ai_diagnosis.get("provider") if ai_diagnosis else None,
                            "ai_model": ai_diagnosis.get("model") if ai_diagnosis else None,
                            "ai_diagnosis": ai_diagnosis.get("text") if ai_diagnosis else None,
                            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                        })
                        self.save_fix_history()
                        return True
                except Exception as e:
                    print(f"[-] Failed to apply fix: {e}")
        return False

    def fix_missing_module(self, script_name: str, error_msg: str, match) -> bool:
        module_name = match.group(1)
        print(f"[*] Installing missing module: {module_name}")
        try:
            subprocess.check_call([sys.executable, "-m", "pip", "install", module_name])
            return True
        except Exception as e:
            print(f"[-] Failed to install {module_name}: {e}")
            return False

    def fix_permission_denied(self, script_name: str, error_msg: str, match) -> bool:
        print("[*] Permission denied - verify file permissions or authorized elevation")
        return sys.platform != "win32"

    def fix_missing_go(self, script_name: str, error_msg: str, match) -> bool:
        print("[!] Go runtime missing for optional external Go scanners")
        return False

    def fix_file_not_found(self, script_name: str, error_msg: str, match) -> bool:
        file_path = match.group(1)
        dir_name = os.path.dirname(file_path)
        if dir_name and not os.path.exists(dir_name):
            try:
                os.makedirs(dir_name, exist_ok=True)
                print(f"[+] Created directory: {dir_name}")
                return True
            except Exception as e:
                print(f"[-] Failed to create directory: {e}")
                return False
        return False

    def fix_network_timeout(self, script_name: str, error_msg: str, match) -> bool:
        print("[*] Network timeout/reset detected - scheduling retry")
        return True
