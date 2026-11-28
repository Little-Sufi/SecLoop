#!/usr/bin/env python3
"""Dynamic AI Provider Auto-Discovery for SecLoop (Zero Hardcoded Models).

Discovers running local LLM engines (Ollama /api/tags + /api/ps, LM Studio,
OpenAI-compatible localhost endpoints) and configured cloud APIs (Gemini, OpenAI,
Anthropic) at runtime without hardcoding model names.
"""
import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass, asdict
from typing import Any, Dict, List, Optional


@dataclass
class DiscoveredProvider:
    provider: str
    endpoint: str
    model: str
    kind: str  # "local" | "cloud"
    status: str  # "active" | "configured"

    def to_dict(self) -> Dict[str, str]:
        return asdict(self)


class AIProviderManager:
    """Dynamically detects available local or cloud AI engines and runs inference."""

    def __init__(self, timeout: float = 2.5):
        self.timeout = timeout

    def _http_get_json(self, url: str, headers: Optional[Dict[str, str]] = None) -> Optional[Any]:
        try:
            req = urllib.request.Request(url, headers=headers or {}, method="GET")
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return json.loads(resp.read().decode("utf-8", errors="replace"))
        except Exception:
            return None

    def _http_post_json(self, url: str, payload: Dict[str, Any], headers: Optional[Dict[str, str]] = None, timeout: float = 15.0) -> Optional[Any]:
        try:
            hdrs = {"Content-Type": "application/json"}
            if headers:
                hdrs.update(headers)
            data = json.dumps(payload).encode("utf-8")
            req = urllib.request.Request(url, data=data, headers=hdrs, method="POST")
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8", errors="replace"))
        except Exception:
            return None

    def detect_ollama(self) -> List[DiscoveredProvider]:
        host = os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434").rstrip("/")
        if not host.startswith(("http://", "https://")):
            host = f"http://{host}"
        found: List[DiscoveredProvider] = []
        running_names = set()

        ps_data = self._http_get_json(f"{host}/api/ps")
        if isinstance(ps_data, dict):
            for m in ps_data.get("models", []):
                name = m.get("name") or m.get("model")
                if name:
                    running_names.add(name)
                    found.append(DiscoveredProvider("ollama", host, name, "local", "active_in_memory"))

        tags_data = self._http_get_json(f"{host}/api/tags")
        if isinstance(tags_data, dict):
            for m in tags_data.get("models", []):
                name = m.get("name") or m.get("model")
                if name and name not in running_names:
                    found.append(DiscoveredProvider("ollama", host, name, "local", "installed"))
        return found

    def detect_openai_compatible_local(self) -> List[DiscoveredProvider]:
        candidates = []
        custom_url = os.environ.get("LOCAL_LLM_URL", "").strip()
        if custom_url:
            candidates.append(custom_url.rstrip("/"))
        candidates.extend(["http://127.0.0.1:1234", "http://127.0.0.1:8000"])

        found: List[DiscoveredProvider] = []
        seen = set()
        for base in candidates:
            if base in seen:
                continue
            seen.add(base)
            data = self._http_get_json(f"{base}/v1/models")
            if isinstance(data, dict) and isinstance(data.get("data"), list):
                for item in data["data"]:
                    mid = item.get("id")
                    if mid:
                        found.append(DiscoveredProvider("openai_compatible", base, mid, "local", "active"))
        return found

    def detect_cloud_providers(self) -> List[DiscoveredProvider]:
        found: List[DiscoveredProvider] = []
        gemini_key = os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")
        if gemini_key:
            model = os.environ.get("GEMINI_MODEL", "").strip()
            if not model:
                data = self._http_get_json(f"https://generativelanguage.googleapis.com/v1beta/models?key={gemini_key}")
                if isinstance(data, dict):
                    for item in data.get("models", []):
                        methods = item.get("supportedGenerationMethods", [])
                        if "generateContent" in methods:
                            model = item.get("name", "").replace("models/", "")
                            break
            found.append(
                DiscoveredProvider(
                    "gemini",
                    "https://generativelanguage.googleapis.com/v1beta",
                    model or "auto-detect-on-call",
                    "cloud",
                    "configured",
                )
            )

        openai_key = os.environ.get("OPENAI_API_KEY")
        if openai_key:
            model = os.environ.get("OPENAI_MODEL", "").strip()
            if not model:
                data = self._http_get_json(
                    "https://api.openai.com/v1/models",
                    headers={"Authorization": f"Bearer {openai_key}"},
                )
                if isinstance(data, dict):
                    ids = [m.get("id", "") for m in data.get("data", []) if "gpt" in m.get("id", "") or "o" in m.get("id", "")]
                    if ids:
                        model = sorted(ids)[0]
            found.append(
                DiscoveredProvider("openai", "https://api.openai.com/v1", model or "auto-detect-on-call", "cloud", "configured")
            )

        anthropic_key = os.environ.get("ANTHROPIC_API_KEY")
        if anthropic_key:
            model = os.environ.get("ANTHROPIC_MODEL", "").strip() or "configured-via-env"
            found.append(DiscoveredProvider("anthropic", "https://api.anthropic.com/v1", model, "cloud", "configured"))
        return found

    def discover_all(self) -> List[DiscoveredProvider]:
        providers: List[DiscoveredProvider] = []
        providers.extend(self.detect_ollama())
        providers.extend(self.detect_openai_compatible_local())
        providers.extend(self.detect_cloud_providers())
        return providers

    def select_best_provider(self, preferred: Optional[str] = None) -> Optional[DiscoveredProvider]:
        all_p = self.discover_all()
        if not all_p:
            return None
        if preferred:
            for p in all_p:
                if preferred.lower() in (p.provider.lower(), p.model.lower()):
                    return p
        # Prefer active local loaded model -> installed local -> configured cloud
        for status in ("active_in_memory", "active", "installed", "configured"):
            for p in all_p:
                if p.status == status:
                    return p
        return all_p[0]

    def generate(self, prompt: str, preferred: Optional[str] = None) -> Optional[Dict[str, str]]:
        target = self.select_best_provider(preferred=preferred)
        if not target:
            return None

        if target.provider == "ollama":
            res = self._http_post_json(
                f"{target.endpoint}/api/generate",
                {"model": target.model, "prompt": prompt, "stream": False},
            )
            if isinstance(res, dict) and res.get("response"):
                return {"provider": "ollama", "model": target.model, "text": res["response"].strip()}

        elif target.provider == "openai_compatible":
            res = self._http_post_json(
                f"{target.endpoint}/v1/chat/completions",
                {"model": target.model, "messages": [{"role": "user", "content": prompt}], "temperature": 0.2},
            )
            if isinstance(res, dict) and res.get("choices"):
                txt = res["choices"][0].get("message", {}).get("content", "").strip()
                if txt:
                    return {"provider": target.provider, "model": target.model, "text": txt}

        elif target.provider == "gemini":
            key = os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")
            if key and target.model != "auto-detect-on-call":
                url = f"{target.endpoint}/models/{target.model}:generateContent?key={key}"
                res = self._http_post_json(url, {"contents": [{"parts": [{"text": prompt}]}]})
                try:
                    txt = res["candidates"][0]["content"]["parts"][0]["text"].strip()
                    return {"provider": "gemini", "model": target.model, "text": txt}
                except Exception:
                    pass

        elif target.provider == "openai":
            key = os.environ.get("OPENAI_API_KEY")
            if key and target.model != "auto-detect-on-call":
                res = self._http_post_json(
                    f"{target.endpoint}/chat/completions",
                    {"model": target.model, "messages": [{"role": "user", "content": prompt}]},
                    headers={"Authorization": f"Bearer {key}"},
                )
                try:
                    txt = res["choices"][0]["message"]["content"].strip()
                    return {"provider": "openai", "model": target.model, "text": txt}
                except Exception:
                    pass

        return None
