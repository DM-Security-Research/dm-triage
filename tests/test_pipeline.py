import json

from dmtriage import cli
from dmtriage.correlate import correlate
from dmtriage.llm import MockProvider, parse_verdict, triage
from dmtriage.models import Finding
from dmtriage.report import to_markdown, to_sarif
from dmtriage.runners import RunResult


def f(tool, line, cwe=("CWE-89",), sev="medium", path="app/db.py", rule="r"):
    return Finding(tool=tool, rule_id=rule, title="t", severity=sev, path=path, line=line,
                   cwe=list(cwe))


def test_correlate_merges_agreeing_tools():
    out = correlate([f("semgrep", 10, sev="high"), f("bandit", 11)])
    assert len(out) == 1
    assert out[0].sources == ["bandit", "semgrep"] and out[0].severity == "high"
    assert out[0].corroborated


def test_correlate_keeps_different_cwes_apart():
    assert len(correlate([f("semgrep", 10), f("bandit", 10, cwe=("CWE-78",))])) == 2


def test_correlate_keeps_distant_lines_apart():
    assert len(correlate([f("semgrep", 10), f("bandit", 30)])) == 2


def test_parse_verdict_tolerates_wrapping_and_bad_values():
    v = parse_verdict('Sure:\n```json\n{"verdict": "WEIRD", "confidence": 7}\n```')
    assert v["verdict"] == "uncertain" and v["confidence"] == 1.0


def test_triage_skips_secrets_and_respects_budget(tmp_path):
    items = [f("gitleaks", 1, cwe=("CWE-798",)), f("semgrep", 5), f("semgrep", 50)]
    stats = triage(items, str(tmp_path), MockProvider(), max_calls=1)
    assert stats == {"llm_calls": 1, "cache_hits": 0, "skipped": 2, "errors": 0}
    assert "not sent" in items[0].rationale


def test_reports_are_valid():
    items = correlate([f("semgrep", 10, sev="high"), f("bandit", 11)])
    sarif = json.loads(to_sarif(items))
    assert sarif["version"] == "2.1.0" and len(sarif["runs"][0]["results"]) == 1
    assert "dm-triage report" in to_markdown(items, {"target": "x", "analyzers": {}})


def test_cli_end_to_end(tmp_path, monkeypatch):
    target = tmp_path / "proj"
    target.mkdir()
    (target / "app.py").write_text("x = 1\n" * 20)

    def fake_run(an, path, timeout, semgrep_config):
        if an.name == "semgrep":
            return RunResult("semgrep", "ok", [f("semgrep", 3, sev="high", path="app.py")])
        if an.name == "bandit":
            return RunResult("bandit", "ok", [f("bandit", 4, path="app.py")])
        return RunResult(an.name, "missing", [], "not installed")

    monkeypatch.setattr(cli, "run_analyzer", fake_run)
    out = tmp_path / "out"
    code = cli.main(["scan", str(target), "-o", str(out), "--fail-on", "high"])
    data = json.loads((out / "findings.json").read_text())
    assert code == 1
    assert len(data["findings"]) == 1 and data["findings"][0]["verdict"] == "true_positive"
    assert (out / "results.sarif").exists() and (out / "report.md").exists()
