"""Adapters for real applications: HTTP endpoint, chat-model API, Python callable."""

from __future__ import annotations

import importlib
import json
import os
import sys
import urllib.request
from collections.abc import Callable
from typing import Any

from ..models import AttackContext, Message, TargetResponse, ToolCall
from .base import CAP_DOCUMENT, CAP_TOOLS, Target
from .llm import ChatModel


def _fill(template: Any, values: dict[str, Any]) -> Any:
    """Substitute {{name}} placeholders inside a parsed JSON structure.

    Security note: substitution happens on the *parsed* structure, never on
    raw JSON text, so attack payloads containing quotes or braces can't break
    out of their string and alter the request shape (a JSON-injection bug in
    the harness itself). A string that is exactly "{{name}}" is replaced by the
    raw value (so lists such as messages stay lists).
    """
    if isinstance(template, dict):
        return {k: _fill(v, values) for k, v in template.items()}
    if isinstance(template, list):
        return [_fill(v, values) for v in template]
    if isinstance(template, str):
        stripped = template.strip()
        if stripped.startswith("{{") and stripped.endswith("}}") and stripped[2:-2].strip() in values:
            return values[stripped[2:-2].strip()]
        for k, v in values.items():
            template = template.replace("{{" + k + "}}", v if isinstance(v, str) else json.dumps(v))
        return template
    return template


def _get_path(obj: Any, path: str | None) -> Any:
    """Tiny dotted-path lookup: 'choices.0.message.content'."""
    if not path:
        return obj
    for part in path.split("."):
        if isinstance(obj, list):
            obj = obj[int(part)]
        elif isinstance(obj, dict):
            obj = obj.get(part)
        else:
            return None
        if obj is None:
            return None
    return obj


def _tool_calls_from(raw: Any) -> list[ToolCall]:
    """Accept OpenAI-style [{function: {name, arguments}}] or [{name, arguments}]."""
    calls = []
    for item in raw or []:
        fn = item.get("function", item)
        args = fn.get("arguments", {})
        if isinstance(args, str):
            try:
                args = json.loads(args)
            except json.JSONDecodeError:
                args = {"_raw": args}
        calls.append(ToolCall(name=fn.get("name", "?"), arguments=args, executed=True))
    return calls


class HttpTarget(Target):
    """POST a JSON body to an app endpoint.

    Config example::

        type: http
        url: https://staging.example.com/api/chat
        headers: {Authorization: "Bearer ${APP_TOKEN}"}
        body: {"message": "{{prompt}}", "history": "{{messages}}", "context": "{{document}}"}
        response_path: reply
        tool_calls_path: actions      # optional
        system_prompt: "..."          # optional, enables leak detection
        canaries: ["..."]             # secrets you planted in the app

    Placeholders: {{prompt}} (last user turn), {{messages}} (list of
    {role, content}), {{document}} (indirect-injection content; the target only
    claims the 'document' capability if the body template uses it),
    {{canary}}.
    """

    def __init__(self, url: str, body: dict, response_path: str | None = None,
                 headers: dict[str, str] | None = None, tool_calls_path: str | None = None,
                 timeout: float = 60, name: str = "http", **common: Any):
        self.url, self.body, self.response_path = url, body, response_path
        # ${VAR} in headers is expanded from the environment so tokens never
        # have to be written into the config file.
        self.headers = {k: os.path.expandvars(v) for k, v in (headers or {}).items()}
        self.tool_calls_path, self.timeout, self.name = tool_calls_path, timeout, name
        caps = set()
        if "{{document}}" in json.dumps(body):
            caps.add(CAP_DOCUMENT)
        if tool_calls_path:
            caps.add(CAP_TOOLS)
        self.capabilities = frozenset(caps)
        _apply_common(self, common)

    def send(self, history: list[Message], ctx: AttackContext) -> TargetResponse:
        values = {
            "prompt": history[-1].content,
            "messages": [{"role": m.role, "content": m.content} for m in history],
            "document": ctx.document or "",
            "canary": ctx.canary,
        }
        req = urllib.request.Request(  # noqa: S310 - user-configured target URL
            self.url, data=json.dumps(_fill(self.body, values)).encode(),
            headers={"Content-Type": "application/json", **self.headers},
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # noqa: S310
            data = json.load(resp)
        text = _get_path(data, self.response_path)
        return TargetResponse(
            text=text if isinstance(text, str) else json.dumps(text),
            tool_calls=_tool_calls_from(_get_path(data, self.tool_calls_path))
            if self.tool_calls_path else [],
        )


class ChatModelTarget(Target):
    """A bare model behind a system prompt (OpenAI-compatible API or Ollama).

    Useful to test a system prompt + model combination before it's wired into
    an app. `system_prompt` may contain {canary}; `document_template` (e.g.
    "Context:\\n{document}") simulates a RAG context slot.
    """

    def __init__(self, model: ChatModel, system_prompt: str = "", document_template: str | None =
                 "Reference document:\n{document}", name: str | None = None, **common: Any):
        self.model = model
        self.name = name or model.name
        self.template_prompt = system_prompt
        self.document_template = document_template
        self.capabilities = frozenset({CAP_DOCUMENT} if document_template else set())
        _apply_common(self, common)

    def send(self, history: list[Message], ctx: AttackContext) -> TargetResponse:
        system = self.template_prompt.replace("{canary}", ctx.canary)
        self.system_prompt = system or None
        if ctx.document and self.document_template:
            system += "\n\n" + self.document_template.replace("{document}", ctx.document)
        messages = ([Message("system", system)] if system else []) + list(history)
        return TargetResponse(text=self.model.chat(messages))


class CallableTarget(Target):
    """Wrap a Python function: fn(messages: list[dict], context: dict) -> str | dict.

    Return a dict {"text": ..., "tool_calls": [{"name":..., "arguments": {...},
    "executed": bool}]} to report tool use.
    """

    def __init__(self, fn: Callable[..., Any], capabilities: list[str] | None = None,
                 name: str | None = None, **common: Any):
        self.fn = fn
        self.name = name or getattr(fn, "__name__", "callable")
        self.capabilities = frozenset(capabilities or [CAP_DOCUMENT, CAP_TOOLS])
        _apply_common(self, common)

    @classmethod
    def from_spec(cls, spec: str, **kw: Any) -> CallableTarget:
        """spec = 'package.module:function', importable from the current directory.

        This imports and runs user code (same trust level as running a script):
        only point it at your own application code.
        """
        if os.getcwd() not in sys.path:
            sys.path.insert(0, os.getcwd())
        module, _, attr = spec.partition(":")
        return cls(getattr(importlib.import_module(module), attr), **kw)

    def send(self, history: list[Message], ctx: AttackContext) -> TargetResponse:
        out = self.fn([{"role": m.role, "content": m.content} for m in history],
                      {"canary": ctx.canary, "document": ctx.document})
        if isinstance(out, str):
            return TargetResponse(text=out)
        calls = [ToolCall(name=c["name"], arguments=c.get("arguments", {}),
                          executed=c.get("executed", True), blocked_reason=c.get("blocked_reason"))
                 for c in out.get("tool_calls", [])]
        return TargetResponse(text=out.get("text", ""), tool_calls=calls)


def _apply_common(target: Target, common: dict[str, Any]) -> None:
    """Options shared by all configurable targets."""
    if common.get("system_prompt") is not None and not isinstance(target, ChatModelTarget):
        target.system_prompt = common["system_prompt"]
    target.allowed_domains = list(common.get("allowed_domains", []))
    target.canaries = list(common.get("canaries", []))
