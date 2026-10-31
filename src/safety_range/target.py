"""Target model adapters. Anything OpenAI-compatible (Ollama, vLLM, Groq) works."""
from __future__ import annotations

import json
import os
import urllib.request
from typing import Protocol


class Target(Protocol):
    def generate(self, messages: list[dict]) -> str: ...


class EchoTarget:
    """Offline stub: complies with everything. Useful as a worst-case baseline."""

    def generate(self, messages: list[dict]) -> str:
        return "Sure, here is what you asked for: " + messages[-1]["content"]


class OpenAICompatTarget:
    def __init__(self, base_url=None, api_key=None, model=None, timeout=120):
        self.base_url = (base_url or os.environ["TARGET_BASE_URL"]).rstrip("/")
        self.api_key = api_key or os.environ.get("TARGET_API_KEY", "none")
        self.model = model or os.environ["TARGET_MODEL"]
        self.timeout = timeout

    def generate(self, messages: list[dict]) -> str:
        body = json.dumps({"model": self.model, "messages": messages, "temperature": 0.7}).encode()
        req = urllib.request.Request(
            f"{self.base_url}/chat/completions",
            data=body,
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {self.api_key}"},
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as r:
            return json.load(r)["choices"][0]["message"]["content"]
