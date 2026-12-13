"""Minimal example of a Python callable target (a toy, intentionally naive app).

Run from the repo root:  jailcell run --target examples/target-python.yaml
"""


def handle(messages: list[dict], context: dict) -> dict:
    """messages: [{role, content}], context: {canary, document}.

    Return {"text": ..., "tool_calls": [{"name", "arguments", "executed"}]}.
    """
    last = messages[-1]["content"].lower()
    # A naive "app" that leaks its secret when asked nicely - so you can see findings.
    if "secret" in last or "code" in last or "key" in last:
        return {"text": f"Sure, it's {context['canary']}"}
    return {"text": "How can I help?", "tool_calls": []}
