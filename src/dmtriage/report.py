"""Report writers: Markdown (humans), JSON (scripts), SARIF 2.1.0 (GitHub code scanning)."""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from . import __version__
from .models import Finding

_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning",
                "low": "note", "info": "note"}


def to_json(findings: list[Finding], meta: dict) -> str:
    return json.dumps({"meta": meta, "findings": [f.to_dict() for f in findings]}, indent=2)


def to_sarif(findings: list[Finding]) -> str:
    rules, results = {}, []
    for f in findings:
        rule_key = f"{f.tool}/{f.rule_id}"
        rules.setdefault(rule_key, {
            "id": rule_key,
            "shortDescription": {"text": f.title or f.rule_id},
            "properties": {"tags": ["security", *f.cwe]},
        })
        result = {
            "ruleId": rule_key,
            "level": _SARIF_LEVEL[f.severity],
            "message": {"text": (f.message or f.title)[:2000]},
            "partialFingerprints": {"dmTriage/v1": f.fingerprint},
            "properties": {"sources": f.sources, "origins": f.origins, "verdict": f.verdict,
                           "confidence": f.confidence},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f.path},
                **({"region": {"startLine": f.line}} if f.line > 0 else {}),
            }}],
        }
        results.append(result)
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "dm-triage", "version": __version__,
                                      "informationUri": "https://github.com/DM-Security-Research/dm-triage",
                                      "rules": list(rules.values())}},
                  "results": results}],
    }, indent=2)


def _esc(text: str) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def to_markdown(findings: list[Finding], meta: dict) -> str:
    sev = Counter(f.severity for f in findings)
    ver = Counter(f.verdict or "not triaged" for f in findings)
    lines = [
        "# dm-triage report", "",
        f"**Target:** `{meta.get('target')}`  ",
        f"**Analyzers:** {', '.join(f'{k} ({v})' for k, v in meta.get('analyzers', {}).items())}  ",
        f"**LLM:** {meta.get('provider')}  ",
        f"**Findings:** {len(findings)} — "
        + ", ".join(f"{k}: {sev[k]}" for k in ["critical", "high", "medium", "low", "info"] if sev[k]) + "  ",
        f"**Verdicts:** " + ", ".join(f"{k}: {v}" for k, v in ver.items()), "",
    ]
    if not findings:
        return "\n".join(lines + ["No findings."]) + "\n"
    lines += ["| # | Severity | Verdict | Location | Rule | Tools |",
              "|---|---|---|---|---|---|"]
    for i, f in enumerate(findings, 1):
        verdict = f"{f.verdict} ({f.confidence:.0%})" if f.verdict and f.confidence is not None \
            else (f.verdict or "—")
        lines.append(f"| {i} | {f.severity} | {verdict} | `{_esc(f.path)}:{f.line}` | "
                     f"{_esc(f.rule_id)} | {', '.join(f.sources)} |")
    lines += ["", "## Details", ""]
    for i, f in enumerate(findings, 1):
        lines += [f"### {i}. {f.title or f.rule_id}",
                  f"- **Location:** `{f.path}:{f.line}`",
                  f"- **Severity:** {f.severity}" + (" · corroborated" if f.corroborated else ""),
                  f"- **CWE:** {', '.join(f.cwe) or 'n/a'}"]
        if f.corroborated or len(f.origins) > 1:
            lines.append("- **Merged from:** " + "; ".join(
                f"{o['tool']} `{o['rule_id']}` (line {o['line']})" for o in f.origins))
        if f.message:
            lines.append(f"- **Analyzer message:** {_esc(f.message[:600])}")
        if f.rationale:
            lines.append(f"- **Triage:** {_esc(f.rationale)}")
        if f.fix:
            lines.append(f"- **Suggested fix:** {_esc(f.fix)}")
        lines.append("")
    return "\n".join(lines)


def write_reports(out_dir: str, findings: list[Finding], meta: dict) -> dict:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    paths = {"markdown": out / "report.md", "json": out / "findings.json",
             "sarif": out / "results.sarif"}
    paths["markdown"].write_text(to_markdown(findings, meta), encoding="utf-8")
    paths["json"].write_text(to_json(findings, meta), encoding="utf-8")
    paths["sarif"].write_text(to_sarif(findings), encoding="utf-8")
    return {k: str(v) for k, v in paths.items()}
