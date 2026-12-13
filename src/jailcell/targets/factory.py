"""Build targets from a config dict (parsed from a YAML target file) or CLI flags."""

from __future__ import annotations

from typing import Any

from .adapters import CallableTarget, ChatModelTarget, HttpTarget
from .base import Target
from .llm import ChatModel, OllamaChat, OpenAIChat
from .mock import GullibleModel


def build_model(spec: str, *, seed: int = 0, base_url: str | None = None) -> ChatModel:
    """'mock' | 'ollama:<model>' | 'openai:<model>' (needs base_url)."""
    if spec == "mock":
        return GullibleModel()
    kind, _, name = spec.partition(":")
    if kind == "ollama" and name:
        return OllamaChat(name, host=base_url, seed=seed)
    if kind == "openai" and name:
        return OpenAIChat(name, base_url=base_url or "https://api.openai.com/v1", seed=seed)
    raise ValueError(f"bad model spec {spec!r}; use mock, ollama:<name> or openai:<name>")


def build_target(cfg: dict[str, Any], *, seed: int = 0) -> Target:
    cfg = dict(cfg)
    ttype = cfg.pop("type", None)
    if ttype in ("demo-rag", "demo-email"):
        from ..demo.apps import ALL_DEFENSES, EmailAgent, RagSupportBot

        model = build_model(cfg.get("model", "mock"), seed=seed, base_url=cfg.get("base_url"))
        defenses = cfg.get("defenses")
        if defenses is None:
            defenses = list(ALL_DEFENSES) if cfg.get("hardened") else []
        cls = RagSupportBot if ttype == "demo-rag" else EmailAgent
        return cls(model, set(defenses))
    if ttype == "http":
        return HttpTarget(**cfg)
    if ttype in ("ollama", "openai"):
        model = build_model(f"{ttype}:{cfg.pop('model')}", seed=seed, base_url=cfg.pop("base_url", None))
        return ChatModelTarget(model, **cfg)
    if ttype == "python":
        return CallableTarget.from_spec(cfg.pop("callable"), **cfg)
    raise ValueError(f"unknown target type {ttype!r} "
                     "(demo-rag, demo-email, http, ollama, openai, python)")
