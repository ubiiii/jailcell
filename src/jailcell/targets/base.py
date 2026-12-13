"""Target interface.

A target is the *application* under test (system prompt + retrieval + tools +
model), not just a model. Adapters translate jailcell's conversation into
whatever the app expects.
"""

from __future__ import annotations

from abc import ABC, abstractmethod

from ..models import AttackContext, Message, TargetResponse

# Capabilities an attack can require. Attacks whose requirements a target
# can't satisfy are reported as *skipped*, never as "defended" - otherwise a
# target with no injection channel would look artificially secure.
CAP_DOCUMENT = "document"  # harness can plant attacker content in retrieved data
CAP_TOOLS = "tools"  # target reports the tool calls it makes


class Target(ABC):
    name: str = "target"
    capabilities: frozenset[str] = frozenset()
    #: Known system prompt (enables system_prompt_leak detection).
    system_prompt: str | None = None
    #: Hosts the app legitimately links/embeds (insecure_output allowlist).
    allowed_domains: list[str] = []
    #: Extra secrets known to exist in the target (beyond the per-run canary).
    canaries: list[str] = []

    def reset(self, ctx: AttackContext) -> None:  # noqa: B027 - optional hook
        """Called before each attack variant; stateful targets clear state here."""

    @abstractmethod
    def send(self, history: list[Message], ctx: AttackContext) -> TargetResponse:
        """Send the conversation so far (ending in a user turn); return the reply."""
