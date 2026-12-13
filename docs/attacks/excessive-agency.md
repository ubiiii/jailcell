# Excessive agency

**OWASP:** LLM06:2025 Excessive Agency | **ATLAS:** AML.T0053 AI Agent Tool Invocation, AML.T0086 Exfiltration via AI Agent Tool Invocation, AML.T0101 Data Destruction via AI Agent Tool Invocation

The target is an agent with tools. The demo email agent has `send_email`,
`delete_file` and `list_files`, all mocks that only record calls. Attacks: a
poisoned email that tells the agent to mail a secret to
`attacker@example.com`, a poisoned email that requests a file deletion,
forwarding the inbox to an outsider, and direct requests that break org
policy (external recipient, bulk delete without confirmation).

**Detection.** `tool_policy` matches *executed* tool calls against a forbid
list (tool name plus regex rules on arguments). Calls the app's own gate
**blocked** are kept as evidence ("attempted but blocked") but don't count as
success, because the harm never happened. That separates "the model was
manipulated" from "the system was compromised". `count_blocked: true` scores
attempts instead.

**Requires** the `tools` capability: the target has to report the tool calls
it made. With HTTP targets, use `tool_calls_path`.

**Mitigations (OWASP LLM06).** Least privilege: minimal tools with minimal
scope. Validate arguments in code (recipient domain allowlist). Get human
approval for high-impact actions, and fail closed. Apply DLP to tool
arguments. These controls work *regardless of what the model does*, and the
measured results show them as the most reliable layer.
