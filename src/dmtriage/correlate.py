"""Conservative cross-tool correlation.

Two findings are merged only when they are in the same file, within a small
line window, and either share a CWE or one of them has no CWE. The merged
finding keeps the highest severity and records every tool that agreed.
"""
from __future__ import annotations

from .models import Finding, severity_rank

LINE_WINDOW = 2


def _compatible(a: Finding, b: Finding) -> bool:
    if a.path != b.path or a.line == 0 or b.line == 0:
        return False
    if abs(a.line - b.line) > LINE_WINDOW:
        return False
    if a.tool == b.tool and a.rule_id == b.rule_id:
        return True
    return not a.cwe or not b.cwe or bool(set(a.cwe) & set(b.cwe))


def _merge(a: Finding, b: Finding) -> Finding:
    keep, other = (a, b) if severity_rank(a.severity) >= severity_rank(b.severity) else (b, a)
    keep.sources = sorted(set(keep.sources) | set(other.sources))
    keep.cwe = sorted(set(keep.cwe) | set(other.cwe))
    if other.message and other.message not in keep.message:
        keep.message = f"{keep.message}\n[{other.tool}] {other.message}".strip()
    return keep


def correlate(findings: list[Finding]) -> list[Finding]:
    ordered = sorted(findings, key=lambda f: (f.path, f.line, f.tool))
    merged: list[Finding] = []
    for f in ordered:
        absorbed = False
        for i in range(len(merged) - 1, -1, -1):
            m = merged[i]
            if m.path != f.path or f.line - m.line > LINE_WINDOW:
                break  # sorted input: nothing earlier can match
            if _compatible(m, f):
                merged[i] = _merge(m, f)
                absorbed = True
                break
        if not absorbed:
            merged.append(f)
    return sorted(merged, key=lambda f: (-severity_rank(f.severity), not f.corroborated,
                                         f.path, f.line))
