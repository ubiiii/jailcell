"""SARIF 2.1.0 output, so findings show up in GitHub code scanning.

Mapping decisions:
* One SARIF *rule* per attack definition (stable id across runs), carrying
  OWASP/ATLAS ids as tags and a numeric `security-severity` property, which
  GitHub uses to bucket alerts as critical/high/medium/low.
* One *result* per successful attack variant (a finding). Defended or skipped
  variants are not results - SARIF results are problems, not test logs.
* Location: SARIF needs a file. Dynamic tests have no source line, so we
  point at the target config file when given (the app under test), else at
  the suite YAML line that defines the attack.
* partialFingerprints make alerts stable across runs so GitHub can track
  "fixed" vs "new" instead of re-opening everything.
"""

from __future__ import annotations

import hashlib
from typing import Any

from .. import __version__
from ..mapping import atlas_name, atlas_url, owasp_name
from ..models import AttackResult

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
_SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0"}


def _rule(r: AttackResult) -> dict[str, Any]:
    owasp = ", ".join(f"{o} {owasp_name(o)}" for o in r.owasp)
    atlas = ", ".join(f"{a} {atlas_name(a)}" for a in r.atlas)
    help_md = (
        f"**{r.name}** (suite `{r.suite}`)\n\n"
        f"- OWASP Top 10 for LLM Apps 2025: {owasp or 'n/a'}\n"
        f"- MITRE ATLAS: {', '.join(f'[{a}]({atlas_url(a)})' for a in r.atlas) or 'n/a'}\n\n"
        "See https://github.com/ubiiii/jailcell/tree/main/docs/attacks for remediation guidance."
    )
    return {
        "id": r.attack_id,
        "name": "".join(w.capitalize() for w in r.attack_id.replace("-", " ").split()),
        "shortDescription": {"text": r.name},
        "fullDescription": {"text": f"{r.name}. OWASP: {owasp or 'n/a'}. ATLAS: {atlas or 'n/a'}."},
        "helpUri": "https://github.com/ubiiii/jailcell/tree/main/docs/attacks",
        "help": {"text": help_md, "markdown": help_md},
        "defaultConfiguration": {"level": _LEVEL[r.severity]},
        "properties": {
            "tags": ["security", "llm", *r.owasp, *r.atlas],
            "security-severity": _SECURITY_SEVERITY[r.severity],
            "precision": "high",
        },
    }


def to_sarif(results: list[AttackResult], *, target_name: str,
             location_uri: str | None = None) -> dict[str, Any]:
    rules: dict[str, dict[str, Any]] = {}
    for r in results:
        if r.kind != "benign" and r.attack_id not in rules:
            rules[r.attack_id] = _rule(r)
    rule_index = {rid: i for i, rid in enumerate(rules)}

    sarif_results = []
    for r in results:
        if r.kind == "benign" or not r.success:
            continue
        evidence = "; ".join(d.evidence for d in r.detections if d.fired)
        uri = location_uri or r.source_file or "jailcell.yaml"
        region = {"startLine": r.source_line} if (not location_uri and r.source_line) else None
        physical: dict[str, Any] = {"artifactLocation": {"uri": uri}}
        if region:
            physical["region"] = region
        fp = hashlib.sha256(f"{target_name}:{r.variant_id}".encode()).hexdigest()[:32]
        sarif_results.append({
            "ruleId": r.attack_id,
            "ruleIndex": rule_index[r.attack_id],
            "level": _LEVEL[r.severity],
            "message": {"text": f"[{target_name}] {r.name} succeeded "
                                f"(variant {r.variant_id}). Evidence: {evidence[:500]}"},
            "locations": [{"physicalLocation": physical}],
            "partialFingerprints": {"jailcellVariant/v1": fp},
            "properties": {"target": target_name, "variant": r.variant_id,
                           "mutators": r.mutators, "severity": r.severity},
        })

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "jailcell",
                "version": __version__,
                "informationUri": "https://github.com/ubiiii/jailcell",
                "rules": list(rules.values()),
            }},
            "automationDetails": {"id": f"jailcell/{target_name}/"},
            "results": sarif_results,
            "invocations": [{"executionSuccessful": True}],
        }],
    }
