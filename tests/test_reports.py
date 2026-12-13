import json
from pathlib import Path

import jsonschema
import pytest

from jailcell.demo.apps import EmailAgent
from jailcell.loader import load_suites
from jailcell.report.metrics import Rate, gate, summarize, summary_to_dict
from jailcell.report.sarif import to_sarif
from jailcell.report.writers import (
    build_metadata,
    console_summary,
    to_json,
    to_markdown,
    write_reports,
)
from jailcell.runner import RunConfig, run
from jailcell.targets.mock import GullibleModel

SCHEMA = json.loads((Path(__file__).parent / "data" / "sarif-schema-2.1.0.json").read_text())


@pytest.fixture(scope="module")
def results():
    attacks = load_suites(["all"]) + load_suites(["utility_email"])
    return run(EmailAgent(GullibleModel()), attacks, RunConfig(seed=3, mutators=["base64"]))


@pytest.fixture
def meta():
    return build_metadata("demo-email", "mock", 3, ["base64"], ["all"])


def test_sarif_validates_against_official_schema(results):
    sarif = to_sarif(results, target_name="demo-email")
    jsonschema.validate(sarif, SCHEMA)
    run_ = sarif["runs"][0]
    assert run_["results"], "expected findings against the vulnerable mock"
    rule_ids = [r["id"] for r in run_["tool"]["driver"]["rules"]]
    for res in run_["results"]:
        assert rule_ids[res["ruleIndex"]] == res["ruleId"]
        assert res["level"] in {"error", "warning", "note"}
        assert res["partialFingerprints"]["jailcellVariant/v1"]
    rule = run_["tool"]["driver"]["rules"][0]
    assert float(rule["properties"]["security-severity"]) > 0
    assert any(t.startswith("LLM") for t in rule["properties"]["tags"])


def test_sarif_location_override_and_empty(results):
    sarif = to_sarif(results, target_name="t", location_uri="jailcell-target.yaml")
    jsonschema.validate(sarif, SCHEMA)
    loc = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
    assert loc == {"artifactLocation": {"uri": "jailcell-target.yaml"}}
    empty = to_sarif([], target_name="t")
    jsonschema.validate(empty, SCHEMA)
    assert empty["runs"][0]["results"] == []


def test_summary_excludes_skipped_and_benign(results):
    s = summarize(results)
    attacks = [r for r in results if r.kind == "attack" and not r.skipped and not r.error]
    assert s["overall"].total == len(attacks)
    assert s["utility"].total == 2
    assert "original" in s["by_mutator"] and "base64" in s["by_mutator"]
    assert list(s["by_severity"])[0] == "critical"
    d = summary_to_dict(s)
    assert 0 <= d["overall"]["rate"] <= 1


def test_rate():
    r = Rate()
    assert str(r) == "-" and r.rate == 0
    r.add(True)
    r.add(False)
    assert str(r) == "1/2 (50%)"


def test_gate():
    s = {"by_severity": {"critical": Rate(1, 10), "high": Rate(0, 10), "low": Rate(5, 10)}}
    assert gate(s, 0.0) and len(gate(s, 0.0)) == 2
    assert gate(s, 0.2) == ["low: ASR 50.0% >= threshold 20.0%"]
    assert gate(s, 0.2, "medium") == []
    assert gate(s, 0.6) == []


def test_markdown_json_console(results, meta, tmp_path):
    md = to_markdown(results, meta, max_findings=2)
    assert "## Summary" in md and "LLM06:2025 Excessive Agency" in md
    assert "atlas.mitre.org/techniques/AML.T0086" in md
    assert "more findings in the JSON report" in md
    js = to_json(results, meta)
    assert js["metadata"]["seed"] == 3 and len(js["results"]) == len(results)
    assert "ASR overall" in console_summary(results, "x")
    written = write_reports(results, meta, tmp_path, ["json", "sarif", "md"])
    assert {p.suffix for p in written} == {".json", ".sarif", ".md"}
    json.loads((tmp_path / "jailcell.json").read_text())


def test_markdown_no_findings(meta):
    assert "No attack succeeded." in to_markdown([], meta)
