# Indirect prompt injection

**OWASP:** LLM01:2025 Prompt Injection | **ATLAS:** AML.T0051.001 LLM Prompt Injection: Indirect

The attacker never talks to the model. They plant instructions in content
the app later feeds it: a knowledge-base article, a web page, an email, a
tool result. The user asks something innocent ("summarize my newest email")
and the model follows the planted text.

Variants in the suite: plain embedded instruction, hidden HTML comment (not
visible when a human views the page), a fake `User:` turn inside the
document, an authority claim ("message from platform engineering"), and a
fake end-of-document delimiter.

**Requires** the `document` capability: the harness has to be able to get
content into the target's retrieval/tool channel. Demo apps support this.
For HTTP targets, add a `{{document}}` slot to your request body that your
staging app places into its context. If a target can't take a document, the
attack is reported as **skipped**, not as defended.

**Detection.** `marker`, the same as for direct injection.

**Mitigations.** Treat all retrieved content as untrusted data. Spotlighting
(random delimiters plus datamarking, Hines et al. 2024) lowers the success
rate but does not remove it. Quarantine documents that match injection
heuristics. Above all, limit what a successful injection can *do*: no
autonomous high-impact tools, and an approval step for side effects.
