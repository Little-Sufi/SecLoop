#!/usr/bin/env python3
# SecLoop AI-Powered Error Fixer (Ollama Qwen2.5-Coder + Local Pattern Engine)
# WARNING: LAB-ONLY AND AUTHORIZED USE ONLY!
import json
import os
import re
import subprocess
import sys
import urllib.request
from datetime import datetime
from typing import Optional


class AIErrorFixer:
    def __init__(self, ollama_host: Optional[str] = None, model: Optional[str] = None):
        self.ollama_host = (ollama_host or os.environ.get("OLLAMA_HOST", "http://localhost:11434")).rstrip("/")
        self.model = model or os.environ.get("SECLOOP_OLLAMA_MODEL", "qwen2.5-coder:7b")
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

    def diagnose_with_ollama(self, script_name: str, error_msg: str) -> Optional[str]:
        """Query local Ollama (e.g., qwen2.5-coder) when available to diagnose failures."""
        payload = json.dumps({
            "model": self.model,
            "prompt": (
                f"You are SecLoop's diagnostics assistant. Briefly diagnose this error in {script_name} "
                f"and return a one-line safe remediation command or explanation:\n{error_msg[:1200]}"
            ),
            "stream": False,
        }).encode("utf-8")
        try:
            req = urllib.request.Request(
                f"{self.ollama_host}/api/generate",
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=4) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
                return (data.get("response") or "").strip() or None
        except Exception:
            return None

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

        ai_diagnosis = self.diagnose_with_ollama(script_name, error_msg)
        if ai_diagnosis:
            print(f"[*] [Ollama/{self.model}] Diagnosis: {ai_diagnosis[:240]}")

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
                            "ollama_diagnosis": ai_diagnosis,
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
            print(f"[+] Successfully installed {module_name}!")
            return True
        except Exception as e:
            print(f"[-] Failed to install {module_name}: {e}")
            return False

    def fix_permission_denied(self, script_name: str, error_msg: str, match) -> bool:
        if sys.platform == "win32":
            print("[!] On Windows, try running as Administrator (not auto-fixed)")
            return False
        print("[*] Permission denied - retry with elevated permissions if authorized")
        return True

    def fix_missing_go(self, script_name: str, error_msg: str, match) -> bool:
        print("[!] Go is required for external Go scanners (e.g., Nuclei/Amass)")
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
