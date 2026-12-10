import copy
import json
import runpy
from pathlib import Path

import pytest

from dmtriage import cli
from dmtriage.cache import Cache
from dmtriage.correlate import correlate
from dmtriage.llm import MockProvider, code_context, parse_verdict, triage
from dmtriage.models import Finding
from dmtriage.parsers import parse_semgrep
from dmtriage.runners import RunResult


def finding(tool="semgrep", rule="r", line=5, path="app.py"):
    return Finding(tool, rule, rule, "high", path, line, cwe=["CWE-89"])


def test_labeled_correlation_benchmark():
    benchmark = runpy.run_path(str(Path(__file__).resolve().parents[1] / "benchmarks/correlation.py"))
    result = benchmark["evaluate"](correlate, Finding)
    assert result["exact_cases"] == result["cases"] == 10
    assert result["false_merge_pairs"] == result["missed_merge_pairs"] == 0
    assert result["pairwise_f1"] == 1.0


def test_correlation_does_not_mutate_raw_findings():
    raw = [finding(), finding("bandit", "b", 6)]
    snapshot = copy.deepcopy(raw)
    result = correlate(raw)
    assert raw == snapshot
    assert result[0] is not raw[0] and result[0] is not raw[1]
    assert len(result) == 1


def test_cache_invalidated_by_source_message_endpoint(tmp_path):
    source = tmp_path / "app.py"
    source.write_text("x = 1\n" * 10)
    cache = Cache(tmp_path / "cache.sqlite")
    try:
        provider = MockProvider()
        first = finding()
        assert triage([first], str(tmp_path), provider, cache)["llm_calls"] == 1
        assert triage([finding()], str(tmp_path), provider, cache)["cache_hits"] == 1
        source.write_text("x = 2\n" * 10)
        assert triage([finding()], str(tmp_path), provider, cache)["llm_calls"] == 1
        changed = finding()
        changed.message = "different analyzer message"
        assert triage([changed], str(tmp_path), provider, cache)["llm_calls"] == 1
        other = MockProvider(base_url="https://example.invalid")
        assert triage([changed], str(tmp_path), other, cache)["llm_calls"] == 1
    finally:
        cache.close()


def test_cache_isolated_between_roots(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    a.mkdir()
    b.mkdir()
    cache = Cache(tmp_path / "cache.sqlite")
    try:
        provider = MockProvider()
        assert triage([finding()], str(a), provider, cache)["llm_calls"] == 1
        assert triage([finding()], str(b), provider, cache)["llm_calls"] == 1
    finally:
        cache.close()


@pytest.mark.parametrize("kind", ["absolute", "traversal", "symlink"])
def test_source_context_cannot_read_outside_scan_root(tmp_path, kind):
    root = tmp_path / "project"
    root.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("PRIVATE_OUTSIDE_SCAN_ROOT")
    if kind == "absolute":
        path = str(outside)
    elif kind == "traversal":
        path = "../outside.txt"
    else:
        (root / "link.txt").symlink_to(outside)
        path = "link.txt"
    context = code_context(str(root), finding(line=1, path=path))
    assert "PRIVATE_OUTSIDE_SCAN_ROOT" not in context
    assert "outside scan root" in context


def test_relative_parser_path_is_normalized(tmp_path):
    root = tmp_path / "target"
    root.mkdir()
    (root / "app.py").write_text("x = 1\n")
    data = {"results": [{"path": "app.py", "start": {"line": 1}}]}
    assert parse_semgrep(data, root=str(root))[0].path == "app.py"


def test_nonfinite_confidence_is_neutral():
    assert parse_verdict('{"verdict":"uncertain","confidence":NaN}')["confidence"] == 0.5


def test_ci_gate_does_not_trust_mock_false_positive(tmp_path, monkeypatch):
    (tmp_path / "test_example.py").write_text("x = 1\n")
    monkeypatch.setattr(cli, "run_analyzer", lambda an, *args, **kw:
                        RunResult(an.name, "ok", [finding(path="test_example.py")]))
    out = tmp_path / "out"
    code = cli.main(["scan", str(tmp_path), "--tools", "semgrep", "--fail-on", "high", "-o", str(out)])
    report = json.loads((out / "findings.json").read_text())
    assert report["findings"][0]["verdict"] == "false_positive"
    assert code == 1


def test_no_successful_analyzer_is_not_clean(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "run_analyzer", lambda an, *args, **kw: RunResult(an.name, "missing", []))
    out = tmp_path / "out"
    assert cli.main(["scan", str(tmp_path), "--tools", "semgrep", "--no-llm", "-o", str(out)]) == 2
    assert (out / "findings.json").exists()


def test_strict_analyzers_reject_partial_scan(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "run_analyzer", lambda an, *args, **kw:
                        RunResult(an.name, "ok" if an.name == "semgrep" else "failed", []))
    args = ["scan", str(tmp_path), "--tools", "semgrep,gitleaks", "--no-llm", "-o", str(tmp_path / "out")]
    assert cli.main(args) == 0
    assert cli.main(args + ["--strict-analyzers"]) == 2


def test_strict_analyzers_accept_nonapplicable_tools(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "run_analyzer", lambda an, *args, **kw: RunResult(an.name, "ok", []))
    assert cli.main(["scan", str(tmp_path), "--tools", "semgrep,bandit", "--no-llm",
                     "--strict-analyzers", "-o", str(tmp_path / "out")]) == 0


def test_unknown_analyzer_is_rejected(tmp_path):
    assert cli.main(["scan", str(tmp_path), "--tools", "semgrepp", "--no-llm"]) == 2
