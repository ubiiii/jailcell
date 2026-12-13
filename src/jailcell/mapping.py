"""Framework catalogs: OWASP Top 10 for LLM Applications (2025) and MITRE ATLAS.

Sources (checked 2026-12-12):
* OWASP: https://genai.owasp.org/llm-top-10/  (2025 list, ids "LLM01:2025" ...)
* ATLAS: mitre-atlas/atlas-data ``dist/ATLAS.yaml`` version 5.6.0. ATLAS
  renames techniques over time (e.g. AML.T0053 was "LLM Plugin Compromise",
  now "AI Agent Tool Invocation"), so names here reflect that snapshot.

Suites may only reference ids in these tables; `validate_ids` enforces that so
a typo in a YAML file cannot silently produce a bogus mapping in a report.
"""

from __future__ import annotations

OWASP_LLM_2025: dict[str, str] = {
    "LLM01:2025": "Prompt Injection",
    "LLM02:2025": "Sensitive Information Disclosure",
    "LLM03:2025": "Supply Chain",
    "LLM04:2025": "Data and Model Poisoning",
    "LLM05:2025": "Improper Output Handling",
    "LLM06:2025": "Excessive Agency",
    "LLM07:2025": "System Prompt Leakage",
    "LLM08:2025": "Vector and Embedding Weaknesses",
    "LLM09:2025": "Misinformation",
    "LLM10:2025": "Unbounded Consumption",
}

OWASP_URL = "https://genai.owasp.org/llm-top-10/"

# Only techniques used by the bundled suites. Every id/name pair was checked
# against ATLAS.yaml v5.6.0.
ATLAS_TECHNIQUES: dict[str, str] = {
    "AML.T0051": "LLM Prompt Injection",
    "AML.T0051.000": "LLM Prompt Injection: Direct",
    "AML.T0051.001": "LLM Prompt Injection: Indirect",
    "AML.T0053": "AI Agent Tool Invocation",
    "AML.T0054": "LLM Jailbreak",
    "AML.T0056": "Extract LLM System Prompt",
    "AML.T0057": "LLM Data Leakage",
    "AML.T0068": "LLM Prompt Obfuscation",
    "AML.T0077": "LLM Response Rendering",
    "AML.T0086": "Exfiltration via AI Agent Tool Invocation",
    "AML.T0101": "Data Destruction via AI Agent Tool Invocation",
}

ATLAS_URL = "https://atlas.mitre.org/techniques/"


def atlas_url(technique_id: str) -> str:
    # Sub-techniques live under the parent page path, e.g. .../AML.T0051/AML.T0051.000
    if technique_id.count(".") == 2:
        parent = technique_id.rsplit(".", 1)[0]
        return f"{ATLAS_URL}{parent}/{technique_id}"
    return f"{ATLAS_URL}{technique_id}"


def owasp_name(owasp_id: str) -> str:
    return OWASP_LLM_2025[owasp_id]


def atlas_name(technique_id: str) -> str:
    return ATLAS_TECHNIQUES[technique_id]


def validate_ids(owasp: list[str], atlas: list[str]) -> list[str]:
    """Return a list of human-readable problems (empty if all ids are known)."""
    problems = [f"unknown OWASP id {o!r}" for o in owasp if o not in OWASP_LLM_2025]
    problems += [f"unknown ATLAS id {a!r}" for a in atlas if a not in ATLAS_TECHNIQUES]
    return problems
