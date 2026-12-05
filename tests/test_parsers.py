from dmtriage.parsers import parse_bandit, parse_gitleaks, parse_osv, parse_semgrep

SEMGREP = {"results": [{
    "check_id": "python.lang.security.audit.formatted-sql-query",
    "path": "app/db.py", "start": {"line": 10},
    "extra": {"severity": "WARNING", "message": "SQL built with string formatting",
              "metadata": {"cwe": ["CWE-89: SQL Injection"], "impact": "HIGH"}},
}]}

BANDIT = {"results": [{
    "test_id": "B608", "test_name": "hardcoded_sql_expressions", "issue_severity": "MEDIUM",
    "filename": "app/db.py", "line_number": 11, "issue_text": "Possible SQL injection",
    "issue_cwe": {"id": 89},
}]}

GITLEAKS = [{"RuleID": "generic-api-key", "File": "config.py", "StartLine": 3,
             "Description": "Generic API Key", "Secret": "SHOULD-NOT-APPEAR",
             "Match": "key = SHOULD-NOT-APPEAR"}]

OSV = {"results": [{"source": {"path": "requirements.txt"}, "packages": [{
    "package": {"name": "flask", "version": "0.12"},
    "groups": [{"ids": ["GHSA-xxxx"], "max_severity": "7.5"}],
    "vulnerabilities": [{"id": "GHSA-xxxx", "summary": "DoS in flask",
                         "database_specific": {"cwe_ids": ["CWE-400"]}}],
}]}]}


def test_semgrep():
    (f,) = parse_semgrep(SEMGREP)
    assert f.severity == "high" and f.cwe == ["CWE-89"] and f.line == 10


def test_bandit():
    (f,) = parse_bandit(BANDIT)
    assert f.rule_id == "B608" and f.severity == "medium" and f.cwe == ["CWE-89"]


def test_gitleaks_never_copies_secret():
    (f,) = parse_gitleaks(GITLEAKS)
    assert "SHOULD-NOT-APPEAR" not in str(f.to_dict())
    assert f.cwe == ["CWE-798"]


def test_osv():
    (f,) = parse_osv(OSV)
    assert f.severity == "high" and "flask@0.12" in f.title and f.line == 0
