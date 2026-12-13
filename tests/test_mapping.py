from jailcell.loader import builtin_suite_files, parse_suite
from jailcell.mapping import (
    ATLAS_TECHNIQUES,
    OWASP_LLM_2025,
    atlas_name,
    atlas_url,
    owasp_name,
    validate_ids,
)


def test_owasp_2025_has_ten_entries_with_expected_names():
    assert len(OWASP_LLM_2025) == 10
    assert owasp_name("LLM01:2025") == "Prompt Injection"
    assert owasp_name("LLM05:2025") == "Improper Output Handling"
    assert owasp_name("LLM06:2025") == "Excessive Agency"
    assert owasp_name("LLM07:2025") == "System Prompt Leakage"


def test_atlas_ids_well_formed():
    for tid in ATLAS_TECHNIQUES:
        assert tid.startswith("AML.T")
    assert atlas_name("AML.T0051.001") == "LLM Prompt Injection: Indirect"


def test_atlas_url_for_technique_and_subtechnique():
    assert atlas_url("AML.T0054") == "https://atlas.mitre.org/techniques/AML.T0054"
    assert atlas_url("AML.T0051.000") == "https://atlas.mitre.org/techniques/AML.T0051/AML.T0051.000"


def test_validate_ids_reports_unknown():
    assert validate_ids(["LLM01:2025"], ["AML.T0051"]) == []
    problems = validate_ids(["LLM11:2025"], ["AML.T9999"])
    assert len(problems) == 2


def test_every_builtin_attack_is_mapped():
    for name, path in builtin_suite_files().items():
        for attack in parse_suite(path.read_text(), path.name):
            if attack.kind == "benign":
                continue
            assert attack.owasp, f"{attack.id} has no OWASP mapping"
            assert attack.atlas, f"{attack.id} has no ATLAS mapping"
