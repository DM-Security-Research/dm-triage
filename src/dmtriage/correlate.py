"""Conservative cross-tool correlation.

Two findings are merged only when they are in the same file and within a small
line window, and one of these holds:
  * same tool and same rule (a duplicate report), or
  * different tools that share a CWE, or where one of them reports no CWE.
Two different rules from the SAME tool are never merged, even if they share a
CWE: that is two distinct observations, not independent confirmation.

The merged finding keeps the highest severity, records every tool that agreed,
and keeps each original (tool, rule, line) in `origins` so a merge can be
audited. Output does not depend on the order the analyzers were run in.
"""
from __future__ import annotations

from .models import Finding, severity_rank

LINE_WINDOW = 2


def _compatible(a: Finding, b: Finding) -> bool:
    if a.path != b.path or a.line == 0 or b.line == 0:
        return False
    if abs(a.line - b.line) > LINE_WINDOW:
        return False
    if a.tool == b.tool:
        return a.rule_id == b.rule_id
    return not a.cwe or not b.cwe or bool(set(a.cwe) & set(b.cwe))


def _origin_key(o: dict) -> tuple:
    return (o["tool"], o["rule_id"], o["line"])


def _merge(a: Finding, b: Finding) -> Finding:
    # Ties on severity are broken by tool name so the result never depends on input order.
    keep, other = sorted((a, b), key=lambda f: (-severity_rank(f.severity), f.tool, f.rule_id))
    keep.sources = sorted(set(keep.sources) | set(other.sources))
    keep.origins = sorted({_origin_key(o): o for o in keep.origins + other.origins}.values(),
                          key=_origin_key)
    keep.cwe = sorted(set(keep.cwe) | set(other.cwe))
    if other.message and other.message not in keep.message:
        keep.message = f"{keep.message}\n[{other.tool}] {other.message}".strip()
    return keep


def correlate(findings: list[Finding]) -> list[Finding]:
    ordered = sorted(findings, key=lambda f: (f.path, f.line, f.tool, f.rule_id, f.message))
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
                                         f.path, f.line, f.tool, f.rule_id))
