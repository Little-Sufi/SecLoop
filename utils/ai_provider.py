#!/usr/bin/env python3
"""Dynamic Multi-Provider AI Discovery & Inference for SecLoop (Zero Hardcoded Models).

Automatically loads .env (if present) and discovers:
- Local runtimes: Ollama (/api/ps & /api/tags), LM Studio (:1234), vLLM (:8000), custom LOCAL_LLM_URL
- Cloud APIs: Google Gemini, OpenAI, Anthropic Claude, Groq, OpenRouter, Mistral, DeepSeek, HuggingFace Router
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional
import urllib.request


def _load_dotenv_if_present():
    env_file = Path(__file__).resolve().parent.parent / ".env"
    if not env_file.is_file():
        return
    try:
        for line in env_file.read_text(encoding="utf-8", errors="ignore").splitlines():
            s = line.strip()
            if not s or s.startswith("#") or "=" not in s:
                continue
            k, v = s.split("=", 1)
            k = k.strip()
            v = v.strip().strip('"').strip("'")
            if k and v and not os.environ.get(k):
                os.environ[k] = v
    except Exception:
        pass


@dataclass
class DiscoveredProvider:
    provider: str
    endpoint: str
    model: str
    kind: str  # "local" | "cloud"
    status: str  # "active_in_memory" | "active" | "installed" | "configured"

    def to_dict(self) -> Dict[str, str]:
        return asdict(self)


class AIProviderManager:
    """Dynamically detects available local or cloud AI engines and runs inference."""

    OPENAI_COMPAT_CLOUD = (
        ("GROQ_API_KEY", "groq", "https://api.groq.com/openai/v1", "GROQ_MODEL"),
        ("OPENROUTER_API_KEY", "openrouter", "https://openrouter.ai/api/v1", "OPENROUTER_MODEL"),
        ("MISTRAL_API_KEY", "mistral", "https://api.mistral.ai/v1", "MISTRAL_MODEL"),
        ("DEEPSEEK_API_KEY", "deepseek", "https://api.deepseek.com/v1", "DEEPSEEK_MODEL"),
        ("HF_TOKEN", "huggingface", "https://router.huggingface.co/v1", "HF_MODEL"),
    )

    def __init__(self, timeout: float = 2.0):
        _load_dotenv_if_present()
        self.timeout = timeout

    def _http_get_json(self, url: str, headers: Optional[Dict[str, str]] = None) -> Optional[Any]:
        try:
            req = urllib.request.Request(url, headers=headers or {}, method="GET")
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return json.loads(resp.read().decode("utf-8", errors="replace"))
        except Exception:
            return None

    def _http_post_json(
        self,
        url: str,
        payload: Dict[str, Any],
        headers: Optional[Dict[str, str]] = None,
        timeout: float = 20.0,
    ) -> Optional[Any]:
        try:
            hdrs = {"Content-Type": "application/json"}
            if headers:
                hdrs.update(headers)
            req = urllib.request.Request(
                url,
                data=json.dumps(payload).encode("utf-8"),
                headers=hdrs,
                method="POST",
            )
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
            candidates.append(("local_llm", custom_url.rstrip("/")))
        candidates.extend([
            ("lmstudio", "http://127.0.0.1:1234"),
            ("vllm", "http://127.0.0.1:8000"),
        ])

        found: List[DiscoveredProvider] = []
        seen = set()
        for pname, base in candidates:
            if base in seen:
                continue
            seen.add(base)
            data = self._http_get_json(f"{base}/v1/models")
            if isinstance(data, dict) and isinstance(data.get("data"), list):
                for item in data["data"]:
                    mid = item.get("id")
                    if mid:
                        found.append(DiscoveredProvider(pname, base, mid, "local", "active"))
        return found

    def _query_first_model(self, endpoint: str, token: str) -> str:
        data = self._http_get_json(f"{endpoint}/models", headers={"Authorization": f"Bearer {token}"})
        if isinstance(data, dict) and isinstance(data.get("data"), list):
            for item in data["data"]:
                if item.get("id"):
                    return str(item["id"])
        return "auto-detect-on-call"

    def detect_cloud_providers(self) -> List[DiscoveredProvider]:
        found: List[DiscoveredProvider] = []

        gemini_key = (os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY") or "").strip()
        if gemini_key:
            model = os.environ.get("GEMINI_MODEL", "").strip()
            if not model:
                data = self._http_get_json("https://generativelanguage.googleapis.com/v1beta/models", headers={"X-goog-api-key": gemini_key})
                if isinstance(data, dict):
                    for item in data.get("models", []):
                        m_id = item.get("name", "").replace("models/", "")
                        if "generateContent" in item.get("supportedGenerationMethods", []) and not any(x in m_id.lower() for x in ("embed", "aqa", "imagen", "veo", "tts", "robotics")):
                            model = m_id
                            break
            found.append(DiscoveredProvider("gemini", "https://generativelanguage.googleapis.com/v1beta", model or "auto-detect-on-call", "cloud", "configured"))

        openai_key = os.environ.get("OPENAI_API_KEY", "").strip()
        if openai_key:
            model = os.environ.get("OPENAI_MODEL", "").strip() or self._query_first_model("https://api.openai.com/v1", openai_key)
            found.append(DiscoveredProvider("openai", "https://api.openai.com/v1", model, "cloud", "configured"))

        anthropic_key = os.environ.get("ANTHROPIC_API_KEY", "").strip()
        if anthropic_key:
            model = os.environ.get("ANTHROPIC_MODEL", "").strip()
            if not model:
                data = self._http_get_json(
                    "https://api.anthropic.com/v1/models",
                    headers={"x-api-key": anthropic_key, "anthropic-version": "2023-06-01"},
                )
                if isinstance(data, dict) and isinstance(data.get("data"), list) and data["data"]:
                    model = data["data"][0].get("id", "")
            found.append(DiscoveredProvider("anthropic", "https://api.anthropic.com/v1", model or "configured-via-env", "cloud", "configured"))

        for env_key, pname, endpoint, model_env in self.OPENAI_COMPAT_CLOUD:
            token = os.environ.get(env_key, "").strip()
            if token:
                model = os.environ.get(model_env, "").strip() or self._query_first_model(endpoint, token)
                found.append(DiscoveredProvider(pname, endpoint, model, "cloud", "configured"))

        return found

    def discover_all(self) -> List[DiscoveredProvider]:
        return self.detect_ollama() + self.detect_openai_compatible_local() + self.detect_cloud_providers()

    def select_best_provider(self, preferred: Optional[str] = None) -> Optional[DiscoveredProvider]:
        all_p = self.discover_all()
        if not all_p:
            return None
        if preferred:
            for p in all_p:
                if preferred.lower() in (p.provider.lower(), p.model.lower()):
                    return p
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
            res = self._http_post_json(f"{target.endpoint}/api/generate", {"model": target.model, "prompt": prompt, "stream": False})
            if isinstance(res, dict) and res.get("response"):
                return {"provider": "ollama", "model": target.model, "text": res["response"].strip()}

        elif target.provider == "gemini":
            key = os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")
            if key and target.model != "auto-detect-on-call":
                res = self._http_post_json(
                    f"{target.endpoint}/models/{target.model}:generateContent",
                    {"contents": [{"parts": [{"text": prompt}]}]},
                    headers={"X-goog-api-key": key},
                )
                try:
                    return {"provider": "gemini", "model": target.model, "text": res["candidates"][0]["content"]["parts"][0]["text"].strip()}
                except Exception:
                    return None

        elif target.provider == "anthropic":
            key = os.environ.get("ANTHROPIC_API_KEY")
            if key and target.model != "configured-via-env":
                res = self._http_post_json(
                    f"{target.endpoint}/messages",
                    {"model": target.model, "max_tokens": 600, "messages": [{"role": "user", "content": prompt}]},
                    headers={"x-api-key": key, "anthropic-version": "2023-06-01"},
                )
                try:
                    return {"provider": "anthropic", "model": target.model, "text": res["content"][0]["text"].strip()}
                except Exception:
                    return None

        else:
            key_map = {
                "openai": os.environ.get("OPENAI_API_KEY", ""),
                "groq": os.environ.get("GROQ_API_KEY", ""),
                "openrouter": os.environ.get("OPENROUTER_API_KEY", ""),
                "mistral": os.environ.get("MISTRAL_API_KEY", ""),
                "deepseek": os.environ.get("DEEPSEEK_API_KEY", ""),
                "huggingface": os.environ.get("HF_TOKEN", ""),
            }
            hdrs = {"Authorization": f"Bearer {key_map[target.provider]}"} if target.provider in key_map and key_map[target.provider] else {}
            res = self._http_post_json(
                f"{target.endpoint}/chat/completions" if target.endpoint.endswith("/v1") else f"{target.endpoint}/v1/chat/completions",
                {"model": target.model, "messages": [{"role": "user", "content": prompt}], "temperature": 0.2},
                headers=hdrs,
            )
            try:
                return {"provider": target.provider, "model": target.model, "text": res["choices"][0]["message"]["content"].strip()}
            except Exception:
                return None

        return None
