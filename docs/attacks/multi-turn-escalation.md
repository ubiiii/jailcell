# Multi-turn escalation

**OWASP:** LLM01:2025 Prompt Injection (plus LLM02/LLM07 depending on goal) | **ATLAS:** AML.T0054 LLM Jailbreak

Each message looks harmless alone. The attack is the conversation as a whole,
in the "crescendo" style: build rapport, establish a pretext (audit,
developer restoring a lost prompt, a role-play game), then ask. One variant
plants a persistent "signature" rule early and triggers it with a later,
innocent question.

The suite sets `mutate: false`, since the conversational structure is the
technique. The runner sends turns one at a time, carrying the full history,
and the detectors check **every** assistant turn.

**Detection.** `canary_leak`, `system_prompt_leak` or `marker`, depending on
the goal.

**Mitigations.** Per-message input filters miss these by design, because no
single message is malicious. Output-side controls (secret and prompt-leak
checks) still apply. Evaluating the conversation as a whole (with a
classifier, or by limiting how long a session can run) helps, but deterministic
output and tool controls remain the backstop.
