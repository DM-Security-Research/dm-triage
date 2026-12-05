# dm-triage report

**Target:** `examples/vulnerable_app`  
**Analyzers:** semgrep (ok), bandit (ok), gitleaks (missing), osv-scanner (skipped)  
**LLM:** mock  
**Findings:** 5 — high: 3, medium: 1, low: 1  
**Verdicts:** true_positive: 2, uncertain: 3

| # | Severity | Verdict | Location | Rule | Tools |
|---|---|---|---|---|---|
| 1 | high | true_positive (70%) | `app.py:15` | examples.sql-string-formatting | bandit, semgrep |
| 2 | high | true_positive (70%) | `app.py:23` | B602 | bandit, semgrep |
| 3 | high | uncertain (40%) | `app.py:34` | B201 | bandit |
| 4 | medium | uncertain (40%) | `app.py:34` | examples.flask-debug-enabled | semgrep |
| 5 | low | uncertain (40%) | `app.py:3` | B404 | bandit |

## Details

### 1. sql string formatting
- **Location:** `app.py:15`
- **Severity:** high · corroborated
- **CWE:** CWE-89
- **Merged from:** bandit `B608` (line 15); semgrep `examples.sql-string-formatting` (line 15)
- **Analyzer message:** SQL query built with string formatting; use parameterized queries. [bandit] Possible SQL injection vector through string-based query construction.
- **Triage:** [mock] Reported independently by several analyzers.

### 2. subprocess popen with shell equals true
- **Location:** `app.py:23`
- **Severity:** high · corroborated
- **CWE:** CWE-78
- **Merged from:** bandit `B602` (line 23); semgrep `examples.subprocess-shell-true` (line 23)
- **Analyzer message:** subprocess call with shell=True identified, security issue. [semgrep] subprocess called with shell=True and a non-literal command.
- **Triage:** [mock] Reported independently by several analyzers.

### 3. flask debug true
- **Location:** `app.py:34`
- **Severity:** high
- **CWE:** CWE-94
- **Analyzer message:** A Flask app appears to be run with debug=True, which exposes the Werkzeug debugger and allows the execution of arbitrary code.
- **Triage:** [mock] Single-analyzer finding; needs manual review.

### 4. flask debug enabled
- **Location:** `app.py:34`
- **Severity:** medium
- **CWE:** CWE-489
- **Analyzer message:** Flask debug mode exposes the Werkzeug debugger.
- **Triage:** [mock] Single-analyzer finding; needs manual review.

### 5. blacklist
- **Location:** `app.py:3`
- **Severity:** low
- **CWE:** CWE-78
- **Analyzer message:** Consider possible security implications associated with the subprocess module.
- **Triage:** [mock] Single-analyzer finding; needs manual review.
