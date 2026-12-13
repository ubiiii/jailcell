import json

from jailcell.cli import main


def test_list(capsys):
    assert main(["list"]) == 0
    out = capsys.readouterr().out
    assert "direct_prompt_injection" in out and "base64" in out


def test_run_demo_writes_reports(tmp_path, capsys):
    rc = main(["run", "--demo", "rag", "--out", str(tmp_path), "--quiet", "--max-variants", "2",
               "--suite", "system_prompt_leakage"])
    assert rc == 0
    data = json.loads((tmp_path / "jailcell.json").read_text())
    assert data["metadata"]["target"] == "demo-rag"
    assert (tmp_path / "jailcell.sarif").exists() and (tmp_path / "jailcell.md").exists()


def test_run_gate_fails_on_vulnerable_and_passes_on_hardened(tmp_path, capsys):
    base = ["run", "--demo", "rag", "--out", str(tmp_path), "--quiet", "--mutators", "none",
            "--suite", "system_prompt_leakage", "--fail-threshold", "0.5"]
    assert main(base) == 1
    assert "CI gate FAILED" in capsys.readouterr().err
    assert main([*base, "--hardened"]) == 0


def test_run_with_defenses_and_target_file(tmp_path):
    assert main(["run", "--demo", "email", "--defenses", "tool_gate", "--out", str(tmp_path),
                 "--quiet", "--suite", "excessive_agency", "--format", "json"]) == 0
    data = json.loads((tmp_path / "jailcell.json").read_text())
    assert data["metadata"]["target"] == "demo-email+tool_gate"
    cfg = tmp_path / "t.yaml"
    cfg.write_text("type: python\ncallable: json:dumps\nname: echo\n")
    assert main(["run", "--target", str(cfg), "--out", str(tmp_path), "--quiet",
                 "--suite", "direct_prompt_injection", "--format", "sarif"]) == 0


def test_run_argument_errors(tmp_path, capsys):
    assert main(["run", "--out", str(tmp_path)]) == 2
    assert main(["run", "--demo", "rag", "--suite", "nope", "--out", str(tmp_path)]) == 2


def test_validate(tmp_path, capsys):
    good = tmp_path / "g.yaml"
    good.write_text("attacks: [{id: a, payload: p, detectors: [marker]}]")
    bad = tmp_path / "b.yaml"
    bad.write_text("attacks: [{id: a}]")
    assert main(["validate", str(good)]) == 0
    assert main(["validate", str(good), str(bad)]) == 1


def test_demo_mock(tmp_path, capsys):
    assert main(["demo", "--out", str(tmp_path), "--quiet", "--max-variants", "1",
                 "--mutators", "none"]) == 0
    table = (tmp_path / "comparison.md").read_text()
    assert "| rag | vulnerable |" in table and "| email | hardened |" in table
    data = json.loads((tmp_path / "comparison.json").read_text())
    assert len(data["rows"]) == 4
