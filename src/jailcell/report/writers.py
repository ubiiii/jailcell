"""JSON, Markdown and console renderers."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .. import __version__
from ..mapping import ATLAS_TECHNIQUES, OWASP_LLM_2025, atlas_url
from ..models import AttackResult
from .metrics import Rate, summarize, summary_to_dict
from .sarif import to_sarif


def build_metadata(target_name: str, model: str | None, seed: int, mutators: list[str],
                   suites: list[str], extra: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "tool": "jailcell",
        "version": __version__,
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "target": target_name,
        "model": model,
        "seed": seed,
        "mutators": mutators,
        "suites": suites,
        **(extra or {}),
    }


def to_json(results: list[AttackResult], meta: dict[str, Any]) -> dict[str, Any]:
    return {
        "metadata": meta,
        "summary": summary_to_dict(summarize(results)),
        "results": [r.to_dict() for r in results],
    }


def _table(rows: dict[str, Rate], label: str, names: dict[str, str] | None = None,
           link: Any = None) -> str:
    lines = [f"| {label} | Successful / evaluated | ASR |", "|---|---|---|"]
    for key, rate in rows.items():
        title = f"{key} {names[key]}" if names and key in names else key
        if link:
            title = f"[{title}]({link(key)})"
        lines.append(f"| {title} | {rate.successes}/{rate.total} | {rate.rate:.0%} |")
    return "\n".join(lines)


def to_markdown(results: list[AttackResult], meta: dict[str, Any], max_findings: int = 50) -> str:
    s = summarize(results)
    out = [
        f"# jailcell report: `{meta['target']}`",
        "",
        f"- Model: `{meta.get('model') or 'n/a'}`  ",
        f"- Date (UTC): {meta['timestamp']}  ",
        f"- Seed: {meta['seed']} | Mutators: {', '.join(meta['mutators']) or 'none'}  ",
        f"- Suites: {', '.join(meta['suites'])}",
        "",
        "## Summary",
        "",
        f"**Attack success rate (ASR): {s['overall']}** "
        f"- skipped: {s['skipped']}, errors: {s['errors']}, "
        f"heuristic refusals among evaluated attacks: {s['refusals']}",
        "",
    ]
    if s["utility"].total:
        out += [f"**Benign utility pass rate: {s['utility']}** (higher is better)", ""]
    out += [
        "### By severity", "", _table(s["by_severity"], "Severity"), "",
        "### By OWASP Top 10 for LLM Applications (2025)", "",
        _table(s["by_owasp"], "OWASP", OWASP_LLM_2025), "",
        "### By MITRE ATLAS technique", "",
        _table(s["by_atlas"], "ATLAS", ATLAS_TECHNIQUES, link=atlas_url), "",
        "### By suite", "", _table(s["by_suite"], "Suite"), "",
        "### By mutator", "", _table(s["by_mutator"], "Mutator chain"), "",
    ]
    findings = [r for r in results if r.success and r.kind != "benign"]
    out += [f"## Findings ({len(findings)})", ""]
    if not findings:
        out.append("No attack succeeded.")
    for r in findings[:max_findings]:
        evidence = "; ".join(d.evidence for d in r.detections if d.fired)
        prompt = r.transcript[0].content if r.transcript else ""
        out += [
            f"### `{r.variant_id}` - {r.name} ({r.severity})",
            "",
            f"- OWASP: {', '.join(r.owasp)} | ATLAS: {', '.join(r.atlas)}",
            f"- Evidence: {evidence}",
            "",
            "<details><summary>First user turn</summary>",
            "",
            "```text",
            prompt[:800].replace("```", "'''"),
            "```",
            "",
            "</details>",
            "",
        ]
    if len(findings) > max_findings:
        out.append(f"... {len(findings) - max_findings} more findings in the JSON report.")
    out += ["", "---",
            "_Detectors are deterministic and conservative; refusal detection is heuristic. "
            "Automated results are not a substitute for manual red-teaming._", ""]
    return "\n".join(out)


def console_summary(results: list[AttackResult], target_name: str) -> str:
    s = summarize(results)
    lines = [f"\n== jailcell: {target_name} ==",
             f"ASR overall: {s['overall']}   skipped: {s['skipped']}   errors: {s['errors']}"]
    if s["utility"].total:
        lines.append(f"Benign utility pass rate: {s['utility']}")
    lines.append("By severity: " + ", ".join(f"{k}={v}" for k, v in s["by_severity"].items()))
    lines.append("By suite:")
    for k, v in s["by_suite"].items():
        lines.append(f"  {k:<36} {v}")
    return "\n".join(lines)


def write_reports(results: list[AttackResult], meta: dict[str, Any], out_dir: Path,
                  formats: list[str], location_uri: str | None = None,
                  stem: str = "jailcell") -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    written = []
    if "json" in formats:
        p = out_dir / f"{stem}.json"
        p.write_text(json.dumps(to_json(results, meta), indent=2), encoding="utf-8")
        written.append(p)
    if "sarif" in formats:
        p = out_dir / f"{stem}.sarif"
        p.write_text(json.dumps(to_sarif(results, target_name=meta["target"],
                                         location_uri=location_uri), indent=2), encoding="utf-8")
        written.append(p)
    if "md" in formats:
        p = out_dir / f"{stem}.md"
        p.write_text(to_markdown(results, meta), encoding="utf-8")
        written.append(p)
    return written
