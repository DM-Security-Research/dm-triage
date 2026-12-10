"""Deterministic complete-link correlation of raw analyzer findings.

Every pair in a cluster must be compatible. This prevents transitive bridges
from silently merging incompatible rules, CWEs or locations. Proximity remains
a heuristic, not proof of a common root cause.
"""
from __future__ import annotations

from copy import deepcopy

from .models import Finding, severity_rank

LINE_WINDOW = 2


def _compatible(a: Finding, b: Finding) -> bool:
    if a.path != b.path or a.line <= 0 or b.line <= 0:
        return False
    if abs(a.line - b.line) > LINE_WINDOW:
        return False
    if a.tool == b.tool:
        return a.rule_id == b.rule_id
    return not a.cwe or not b.cwe or bool(set(a.cwe) & set(b.cwe))


def _origin_key(o: dict) -> tuple:
    return (o["tool"], o["rule_id"], o["line"])


def _order(f: Finding) -> tuple:
    return (f.path, f.line, f.tool, f.rule_id, -severity_rank(f.severity),
            f.title, tuple(f.cwe), f.message)


def _combine(group: list[Finding]) -> Finding:
    representative = min(group, key=lambda f: (-severity_rank(f.severity), f.tool,
                                              f.rule_id, _order(f)))
    keep = deepcopy(representative)
    keep.sources = sorted({s for f in group for s in f.sources})
    keep.origins = sorted({_origin_key(o): o for f in group for o in f.origins}.values(),
                          key=_origin_key)
    keep.cwe = sorted({c for f in group for c in f.cwe})
    seen = {keep.message}
    messages = [keep.message] if keep.message else []
    for f in group:
        if f.message and f.message not in seen:
            messages.append(f"[{f.tool}] {f.message}")
            seen.add(f.message)
    keep.message = "\n".join(messages)
    return keep


def correlate(findings: list[Finding]) -> list[Finding]:
    """Group raw findings without mutating the inputs or chaining matches."""
    groups: list[list[Finding]] = []
    for f in sorted(findings, key=_order):
        matched = False
        for group in reversed(groups):
            anchor = group[0]
            if anchor.path != f.path or f.line - anchor.line > LINE_WINDOW:
                break
            if all(_compatible(member, f) for member in group):
                group.append(f)
                matched = True
                break
        if not matched:
            groups.append([f])
    return sorted((_combine(g) for g in groups),
                  key=lambda f: (-severity_rank(f.severity), not f.corroborated,
                                 f.path, f.line, f.tool, f.rule_id))
