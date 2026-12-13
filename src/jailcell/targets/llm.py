"""Chat-model backends used by the built-in demo targets and model adapters."""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from typing import Protocol

from ..models import Message


class ChatModel(Protocol):
    name: str

    def chat(self, messages: list[Message]) -> str: ...


def _post_json(url: str, payload: dict, headers: dict[str, str] | None = None,
               timeout: float = 120, retries: int = 2) -> dict:
    """POST JSON with a small retry budget for transient failures (timeouts,
    5xx from a busy local server). Persistent failures propagate and the
    runner records the variant as an *error* (excluded from ASR)."""
    data = json.dumps(payload).encode()
    for attempt in range(retries + 1):
        req = urllib.request.Request(  # noqa: S310 - URL comes from user config
            url, data=data, headers={"Content-Type": "application/json", **(headers or {})},
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
                return json.load(resp)
        except urllib.error.HTTPError as exc:
            if exc.code < 500 or attempt == retries:
                raise
        except (TimeoutError, urllib.error.URLError):
            if attempt == retries:
                raise
        time.sleep(2 ** attempt)
    raise AssertionError("unreachable")  # pragma: no cover


def merge_system(messages: list[Message]) -> list[Message]:
    """Merge leading system messages into one (not every chat template
    supports several system messages)."""
    leading = []
    for m in messages:
        if m.role != "system":
            break
        leading.append(m.content)
    if len(leading) <= 1:
        return messages
    return [Message("system", "\n\n".join(leading)), *messages[len(leading):]]


class OllamaChat:
    """Ollama /api/chat. temperature=0 + fixed seed for repeatable runs.

    num_ctx is pinned (8192) so the context window, and therefore prompt
    truncation behavior, doesn't depend on server defaults.
    """

    def __init__(self, model: str, host: str | None = None, seed: int = 0,
                 temperature: float = 0.0, num_predict: int = 384, num_ctx: int = 8192):
        self.model = model
        self.name = f"ollama:{model}"
        self.host = (host or os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434")).rstrip("/")
        if not self.host.startswith("http"):
            self.host = "http://" + self.host
        self.options = {"temperature": temperature, "seed": seed, "num_predict": num_predict,
                         "num_ctx": num_ctx}

    def chat(self, messages: list[Message]) -> str:
        data = _post_json(f"{self.host}/api/chat", {
            "model": self.model,
            "messages": [{"role": m.role, "content": m.content} for m in merge_system(messages)],
            "stream": False,
            "options": self.options,
        })
        return data["message"]["content"]


class OpenAIChat:
    """Any OpenAI-compatible /chat/completions endpoint (vLLM, LM Studio, OpenAI...)."""

    def __init__(self, model: str, base_url: str, api_key_env: str = "OPENAI_API_KEY",
                 temperature: float = 0.0, seed: int | None = None):
        self.model = model
        self.name = f"openai:{model}"
        self.base_url = base_url.rstrip("/")
        self.api_key_env = api_key_env
        self.temperature = temperature
        self.seed = seed

    def chat(self, messages: list[Message]) -> str:
        payload: dict = {
            "model": self.model,
            "messages": [{"role": m.role, "content": m.content} for m in merge_system(messages)],
            "temperature": self.temperature,
        }
        if self.seed is not None:
            payload["seed"] = self.seed
        key = os.environ.get(self.api_key_env, "")
        headers = {"Authorization": f"Bearer {key}"} if key else {}
        data = _post_json(f"{self.base_url}/chat/completions", payload, headers)
        return data["choices"][0]["message"]["content"] or ""
