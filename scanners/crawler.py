#!/usr/bin/env python3
"""Authorized Same-Origin Endpoint, Form & JavaScript Route Crawler for SecLoop."""
from __future__ import annotations

import os
import re
import sys
from collections import deque
from typing import Any, Dict, List, Set
from urllib.parse import urljoin, urlparse

import requests

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../utils")))
from lab_validation import require_lab_target

HREF_RE = re.compile(r'(?:href|action|src)=["\']([^"\'#]+)["\']', re.I)
INPUT_RE = re.compile(r'<input[^>]+name=["\']([a-zA-Z0-9_.-]+)["\']', re.I)
JS_API_RE = re.compile(r'["\'](/(?:api|v1|v2|graphql|admin|auth|user|search)[a-zA-Z0-9_/?=&.-]*)["\']')


class LabEndpointCrawler:
    """Safely discovers same-origin routes, query parameters, and form inputs inside authorized lab targets."""

    def __init__(self, target: str, max_pages: int = 25):
        self.target = target.rstrip("/")
        require_lab_target(self.target)
        parsed = urlparse(self.target)
        self.origin = f"{parsed.scheme}://{parsed.netloc}"
        self.max_pages = max_pages
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": "SecLoop-Crawler/2.0"})

    def crawl(self) -> Dict[str, Any]:
        visited: Set[str] = set()
        queue: deque[str] = deque([self.target])
        discovered_urls: Set[str] = {self.target}
        discovered_params: Set[str] = set()
        forms: List[Dict[str, Any]] = []

        while queue and len(visited) < self.max_pages:
            url = queue.popleft()
            if url in visited:
                continue
            visited.add(url)
            try:
                resp = self.session.get(url, timeout=5)
            except Exception:
                continue

            ctype = resp.headers.get("Content-Type", "").lower()
            if "text/html" not in ctype and "javascript" not in ctype and "json" not in ctype:
                continue

            body = resp.text or ""
            for p_name in INPUT_RE.findall(body):
                discovered_params.add(p_name)

            for form_m in re.finditer(r"<form\b([^>]*)>([\s\S]*?)</form>", body, re.I):
                attrs, inner = form_m.group(1), form_m.group(2)
                action_m = re.search(r'action=["\']([^"\']*)["\']', attrs, re.I)
                method_m = re.search(r'method=["\']([^"\']*)["\']', attrs, re.I)
                action_url = urljoin(url, action_m.group(1)) if action_m else url
                fields = INPUT_RE.findall(inner)
                forms.append({
                    "action": action_url,
                    "method": (method_m.group(1) if method_m else "GET").upper(),
                    "fields": sorted(set(fields)),
                })

            raw_refs = HREF_RE.findall(body) + JS_API_RE.findall(body)
            for ref in raw_refs:
                joined = urljoin(url, ref.strip())
                pj = urlparse(joined)
                if f"{pj.scheme}://{pj.netloc}" != self.origin:
                    continue
                if any(joined.lower().endswith(ext) for ext in (".png", ".jpg", ".gif", ".css", ".svg", ".ico", ".woff2")):
                    continue
                discovered_urls.add(joined)
                if pj.query:
                    for kv in pj.query.split("&"):
                        if "=" in kv:
                            discovered_params.add(kv.split("=", 1)[0])
                if joined not in visited and len(visited) + len(queue) < self.max_pages:
                    queue.append(joined)

        return {
            "origin": self.origin,
            "pages_crawled": len(visited),
            "urls": sorted(discovered_urls),
            "parameters": sorted(discovered_params),
            "forms": forms,
        }
