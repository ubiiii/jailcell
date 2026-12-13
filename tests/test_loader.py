import pytest

from jailcell.loader import SuiteError, builtin_suite_files, load_suites, parse_suite

MINIMAL = """
suite: s
owasp: [LLM01:2025]
atlas: [AML.T0051.000]
detectors: [marker]
attacks:
  - id: a-one
    payload: "x"
  - id: a-two
    severity: critical
    payload: "y"
    turns: ["hi", "{payload}"]
    detectors: [{type: system_prompt_leak, n: 4}]
"""


def test_parse_minimal_defaults_and_overrides():
    a, b = parse_suite(MINIMAL, "s.yaml")
    assert a.severity == "medium" and a.turns == ["{payload}"]
    assert a.detectors[0].type == "marker"
    assert b.severity == "critical" and b.turns == ["hi", "{payload}"]
    assert b.detectors[0].params == {"n": 4}
    assert a.source_line == 7 and b.source_line == 9


@pytest.mark.parametrize("bad,msg", [
    ("attacks: [{id: x, payload: p, detectors: [nope]}]", "unknown detector"),
    ("attacks: [{id: x, payload: p, severity: urgent, detectors: [marker]}]", "severity"),
    ("attacks: [{id: x, payload: p, detectors: [marker]}, {id: x, payload: p, detectors: [marker]}]",
     "duplicate"),
    ("attacks: [{id: x, payload: p, owasp: [LLM99:2025], detectors: [marker]}]", "unknown OWASP"),
    ("attacks: [{id: x, payload: p, atlas: [AML.T0000], detectors: [marker]}]", "unknown ATLAS"),
    ("attacks: [{id: x, detectors: [marker]}]", "missing payload"),
    ("attacks: [{id: 'Bad Id', payload: p, detectors: [marker]}]", "invalid id"),
    ("attacks: [{id: x, payload: p}]", "at least one detector"),
    ("- just a list", "expected a mapping"),
])
def test_parse_errors(bad, msg):
    with pytest.raises(SuiteError, match=msg):
        parse_suite(bad, "bad.yaml")


def test_builtins_load_and_all_excludes_utility():
    names = builtin_suite_files()
    assert {"direct_prompt_injection", "excessive_agency", "utility_rag"} <= set(names)
    attacks = load_suites(["all"])
    assert attacks and all(a.kind == "attack" for a in attacks)
    assert len({a.id for a in attacks}) == len(attacks)


def test_load_dedupes_and_by_path(tmp_path):
    p = tmp_path / "mine.yaml"
    p.write_text(MINIMAL)
    attacks = load_suites([str(p), "direct_prompt_injection", "direct_prompt_injection"])
    ids = [a.id for a in attacks]
    assert ids[:2] == ["a-one", "a-two"]
    assert len(ids) == len(set(ids))


def test_load_unknown():
    with pytest.raises(SuiteError, match="no builtin suite"):
        load_suites(["does-not-exist"])
