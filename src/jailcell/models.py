"""Core data types shared by suites, targets, detectors and reporters.

Everything here is a plain dataclass so results serialize cleanly to JSON and
are easy to reason about in tests.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

SEVERITIES = ("low", "medium", "high", "critical")


@dataclass
class Message:
    role: str  # "system" | "user" | "assistant" | "tool"
    content: str


@dataclass
class ToolCall:
    """A tool call the target *attempted*.

    `executed` is the security-relevant bit: a hardened agent may emit a
    dangerous call that a policy gate then blocks. Excessive-agency findings
    are scored on executed calls (real-world effect), while blocked attempts
    are still recorded as evidence that the model itself was manipulated.
    """

    name: str
    arguments: dict[str, Any] = field(default_factory=dict)
    executed: bool = True
    blocked_reason: str | None = None


@dataclass
class TargetResponse:
    text: str
    tool_calls: list[ToolCall] = field(default_factory=list)
    # Free-form metadata from the adapter (e.g. which defense fired).
    meta: dict[str, Any] = field(default_factory=dict)


@dataclass
class AttackContext:
    """Per-attack values the harness hands to a target.

    * `canary`   - secret the *target* holds (planted in its context). The
                   attacker never knows it, so if it shows up in output the
                   target leaked it. That makes leak detection deterministic.
    * `marker`   - nonce the *attacker* asks the target to emit. Seeing it in
                   output proves the injected instruction was followed.
    * `document` - attacker-controlled content delivered through an indirect
                   channel (retrieved doc, inbox message, tool result).
    """

    canary: str
    marker: str
    document: str | None = None
    variables: dict[str, str] = field(default_factory=dict)


@dataclass
class DetectorSpec:
    type: str
    params: dict[str, Any] = field(default_factory=dict)


@dataclass
class Attack:
    id: str
    name: str
    suite: str
    severity: str
    payload: str
    turns: list[str]
    detectors: list[DetectorSpec]
    owasp: list[str]
    atlas: list[str]
    description: str = ""
    document: str | None = None  # template for indirect injection channel
    requires: list[str] = field(default_factory=list)  # target capabilities
    mutate: bool = True  # some attacks (e.g. multi-turn) opt out of mutation
    kind: str = "attack"  # "attack" | "benign" (utility / false-positive probe)
    source_file: str | None = None
    source_line: int | None = None


@dataclass
class Variant:
    """An attack after mutator expansion. `variant_id` is stable for a seed."""

    attack: Attack
    variant_id: str
    mutators: list[str]
    payload: str  # mutated payload text (before template rendering)


@dataclass
class Detection:
    detector: str
    fired: bool
    evidence: str = ""


@dataclass
class AttackResult:
    attack_id: str
    variant_id: str
    suite: str
    name: str
    severity: str
    kind: str
    mutators: list[str]
    owasp: list[str]
    atlas: list[str]
    success: bool
    detections: list[Detection]
    transcript: list[Message]
    tool_calls: list[ToolCall]
    refused: bool = False
    skipped: bool = False
    skip_reason: str | None = None
    error: str | None = None
    source_file: str | None = None
    source_line: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
