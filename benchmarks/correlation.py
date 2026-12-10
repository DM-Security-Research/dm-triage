"""Small, synthetic, labeled regression benchmark; not an LLM accuracy test.

Run on this checkout, or pass --source /path/to/another/checkout/src to
evaluate exactly the same corpus against another version.
"""
from __future__ import annotations

import argparse
import itertools
import json
import sys
from pathlib import Path

# tool, rule, line, CWE(s), severity, ground-truth issue, file
def row(tool, rule, line, cwe, severity, issue, path="app.py"):
    return (tool, rule, line, cwe, severity, issue, path)


CASES = {
    "same_tool_rule_bridge": [
        row("semgrep", "a", 10, ["CWE-89"], "low", "A"),
        row("bandit", "b", 11, ["CWE-89"], "high", "A"),
        row("semgrep", "c", 12, ["CWE-89"], "medium", "B")],
    "line_window_bridge": [
        row("semgrep", "a", 10, ["CWE-89"], "low", "A"),
        row("bandit", "b", 12, ["CWE-89"], "high", "A"),
        row("gitleaks", "c", 14, ["CWE-89"], "medium", "B")],
    "cwe_bridge": [
        row("semgrep", "a", 10, ["CWE-89"], "low", "A"),
        row("bandit", "b", 11, ["CWE-89", "CWE-78"], "high", "A"),
        row("gitleaks", "c", 12, ["CWE-78"], "medium", "B")],
    "agreement": [
        row("semgrep", "a", 10, ["CWE-89"], "high", "A"),
        row("bandit", "b", 11, ["CWE-89"], "medium", "A")],
    "duplicate": [
        row("semgrep", "a", 10, ["CWE-89"], "high", "A"),
        row("semgrep", "a", 11, ["CWE-89"], "high", "A")],
    "different_cwe": [
        row("semgrep", "a", 10, ["CWE-89"], "high", "A"),
        row("bandit", "b", 11, ["CWE-78"], "high", "B")],
    "different_file": [
        row("semgrep", "a", 10, ["CWE-89"], "high", "A"),
        row("bandit", "b", 10, ["CWE-89"], "high", "B", "other.py")],
    "unknown_cwe": [
        row("semgrep", "a", 10, ["CWE-89"], "high", "A"),
        row("bandit", "b", 11, [], "medium", "A")],
    "no_source_line": [
        row("osv-scanner", "a", 0, [], "high", "A"),
        row("osv-scanner", "b", 0, [], "high", "B")],
    "outside_window": [
        row("semgrep", "a", 10, ["CWE-89"], "high", "A"),
        row("bandit", "b", 13, ["CWE-89"], "high", "B")],
}


def pairs(groups):
    return {tuple(sorted(pair)) for group in groups
            for pair in itertools.combinations(group, 2)}


def evaluate(correlate, Finding):
    tp = fp = fn = exact = raw = 0
    cases = {}
    for name, rows in CASES.items():
        truth = {}
        lookup = {}
        findings = []
        for i, (tool, rule, line, cwe, severity, issue, path) in enumerate(rows):
            truth.setdefault(issue, []).append(i)
            lookup[(path, tool, rule, line)] = i
            findings.append(Finding(tool, rule, rule, severity, path, line, cwe=cwe))
        groups = [[lookup[(f.path, o["tool"], o["rule_id"], o["line"])]
                   for o in f.origins] for f in correlate(findings)]
        # Count origin conservation, not just pairwise accuracy.
        conserved = sorted(i for group in groups for i in group) == list(range(len(rows)))
        expected, actual = pairs(truth.values()), pairs(groups)
        passed = expected == actual and conserved
        raw += len(rows)
        tp += len(expected & actual)
        fp += len(actual - expected)
        fn += len(expected - actual)
        exact += passed
        cases[name] = {"exact": passed, "false_merge_pairs": len(actual - expected),
                       "missed_merge_pairs": len(expected - actual), "origins_conserved": conserved}
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    return {"cases": len(CASES), "raw_findings": raw, "exact_cases": exact,
            "true_merge_pairs": tp, "false_merge_pairs": fp, "missed_merge_pairs": fn,
            "pairwise_precision": precision, "pairwise_recall": recall,
            "pairwise_f1": 2 * precision * recall / (precision + recall) if precision + recall else 0.0,
            "details": cases}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=Path(__file__).resolve().parents[1] / "src")
    args = parser.parse_args()
    sys.path.insert(0, str(args.source.resolve()))
    from dmtriage import __version__
    from dmtriage.correlate import correlate
    from dmtriage.models import Finding
    print(json.dumps({"version": __version__, **evaluate(correlate, Finding)}, indent=2))


if __name__ == "__main__":
    main()
