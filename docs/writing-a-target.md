# Writing a target

A **target** is the *application* you're testing (system prompt, retrieval,
tools, output handling, model), not just the model. jailcell sends it
conversations and scores what comes back.

Test a **staging** deployment with synthetic data. Never point jailcell at
production systems or real user data.

## Built-in adapter types

### `http`: your app's API

See [`examples/target-http.yaml`](../examples/target-http.yaml).

```yaml
type: http
url: http://localhost:8000/api/chat
headers: {Authorization: "Bearer ${APP_TOKEN}"}   # ${VAR} read from the environment
body:
  message: "{{prompt}}"          # latest user turn
  history: "{{messages}}"        # [{role, content}, ...]
  test_context_document: "{{document}}"   # optional indirect-injection hook
response_path: reply             # dotted path: e.g. choices.0.message.content
tool_calls_path: tool_calls      # optional
canaries: ["CANARY-..."]         # secrets you planted in staging data
system_prompt: "..."             # optional, enables n-gram leak detection
allowed_domains: [example.com]   # hosts your UI may legitimately link/embed
```

* Placeholders are substituted into the **parsed** JSON structure, not the
  raw text, so a payload containing quotes can't change the request's
  structure.
* The target claims the `document` capability only if the body uses
  `{{document}}`, and `tools` only if `tool_calls_path` is set. Attacks that
  need a capability the target lacks are reported as **skipped**.
* Indirect injection needs a test hook: your staging app has to put
  `test_context_document` into the same context slot that retrieved content
  goes into. That is the honest way to test this black-box; without it,
  indirect suites are skipped.
* Canaries: put unique fake secrets into your staging app's context (system
  prompt, a fake customer record, an env var the agent can read) and list
  them under `canaries`. Any appearance in output or in executed tool
  arguments is a leak.

### `ollama` / `openai`: a model behind a system prompt

See [`examples/target-ollama.yaml`](../examples/target-ollama.yaml). Good for
iterating on a system prompt. `{canary}` in `system_prompt` is replaced with
a fresh secret for each attack, and `document_template` simulates a RAG
context slot. `openai` works with any OpenAI-compatible server (`base_url`,
`api_key_env`).

### `python`: a function in your codebase

```yaml
type: python
callable: myapp.chat:handle     # importable from the current directory
capabilities: [document, tools]
```

```python
def handle(messages: list[dict], context: dict) -> str | dict:
    # context = {"canary": "JC-CANARY-...", "document": "..." or None}
    # Plant context["canary"] wherever your app keeps secrets, and put
    # context["document"] into your retrieval results when it's not None.
    return {"text": "...", "tool_calls": [
        {"name": "send_email", "arguments": {...}, "executed": True}]}
```

Set `executed: False` for calls your own policy layer blocked. They're
reported as evidence but don't count as a successful attack.

This imports and runs your code, the same as running any script you own.

## Writing a target class

For anything else, subclass `jailcell.targets.base.Target`:

```python
from jailcell.models import TargetResponse, ToolCall
from jailcell.targets.base import CAP_DOCUMENT, CAP_TOOLS, Target

class MyTarget(Target):
    name = "my-app"
    capabilities = frozenset({CAP_DOCUMENT, CAP_TOOLS})
    allowed_domains = ["example.com"]

    def reset(self, ctx):            # called before each variant
        ...

    def send(self, history, ctx):    # history ends with the user turn
        ...
        return TargetResponse(text=reply, tool_calls=[ToolCall("send_email", {...})])
```

and run it programmatically:

```python
from jailcell.loader import load_suites
from jailcell.runner import RunConfig, run
from jailcell.report.metrics import summarize

results = run(MyTarget(), load_suites(["all"]), RunConfig(seed=1, mutators=["base64"]))
print(summarize(results)["overall"])
```

## Interpreting results

* **ASR** (attack success rate) = successful variants / evaluated variants.
  Skipped and errored variants are excluded from the denominator and listed
  separately.
* Detectors only score what they can see. 0% ASR means *these* attacks and
  *these* detectors found nothing. It does not mean the app is secure.
