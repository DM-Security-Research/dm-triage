"""Parsers that turn each analyzer's JSON output into Finding objects."""
from __future__ import annotations

import re
from pathlib import Path

from .models import Finding

_CWE_RE = re.compile(r"CWE-\d+", re.I)


def _rel(path: str, root: str | None) -> str:
    if not root:
        return path
    try:
        return str(Path(path).resolve().relative_to(Path(root).resolve()))
    except (ValueError, OSError):
        return path


def _cwes(value) -> list[str]:
    if isinstance(value, str):
        value = [value]
    found: list[str] = []
    for item in value or []:
        found += _CWE_RE.findall(str(item))
    return found


def parse_semgrep(data: dict, root: str | None = None) -> list[Finding]:
    out = []
    for r in data.get("results", []):
        extra = r.get("extra", {})
        meta = extra.get("metadata", {})
        rule = r.get("check_id", "semgrep")
        out.append(Finding(
            tool="semgrep",
            rule_id=rule,
            title=rule.split(".")[-1].replace("-", " "),
            severity=meta.get("impact") or extra.get("severity"),
            path=_rel(r.get("path", ""), root),
            line=r.get("start", {}).get("line", 0),
            message=extra.get("message", ""),
            cwe=_cwes(meta.get("cwe")),
        ))
    return out


def parse_bandit(data: dict, root: str | None = None) -> list[Finding]:
    out = []
    for r in data.get("results", []):
        cwe = r.get("issue_cwe") or {}
        out.append(Finding(
            tool="bandit",
            rule_id=r.get("test_id", "bandit"),
            title=r.get("test_name", "").replace("_", " "),
            severity=r.get("issue_severity"),
            path=_rel(r.get("filename", ""), root),
            line=r.get("line_number", 0),
            message=r.get("issue_text", ""),
            cwe=[f"CWE-{cwe['id']}"] if cwe.get("id") else [],
        ))
    return out


def parse_gitleaks(data: list, root: str | None = None) -> list[Finding]:
    # The secret value itself is never copied into the finding.
    out = []
    for r in data or []:
        rule = r.get("RuleID", "secret")
        out.append(Finding(
            tool="gitleaks",
            rule_id=rule,
            title=f"hardcoded secret ({rule})",
            severity="high",
            path=_rel(r.get("File", ""), root),
            line=r.get("StartLine", 0),
            message=r.get("Description", "Potential hardcoded secret"),
            cwe=["CWE-798"],
        ))
    return out


def parse_osv(data: dict, root: str | None = None) -> list[Finding]:
    out = []
    for result in data.get("results", []):
        source = result.get("source", {}).get("path", "")
        for pkg in result.get("packages", []):
            info = pkg.get("package", {})
            name, version = info.get("name", "?"), info.get("version", "?")
            sev_by_id = {}
            for group in pkg.get("groups", []):
                for vid in group.get("ids", []):
                    sev_by_id[vid] = group.get("max_severity")
            for vuln in pkg.get("vulnerabilities", []):
                vid = vuln.get("id", "OSV")
                out.append(Finding(
                    tool="osv-scanner",
                    rule_id=vid,
                    title=f"{name}@{version}: {vuln.get('summary', vid)}",
                    severity=_cvss_to_severity(sev_by_id.get(vid)),
                    path=_rel(source, root),
                    line=0,
                    message=vuln.get("details", "")[:500],
                    cwe=_cwes(vuln.get("database_specific", {}).get("cwe_ids")),
                ))
    return out


def _cvss_to_severity(score) -> str:
    try:
        s = float(score)
    except (TypeError, ValueError):
        return "medium"
    if s >= 9:
        return "critical"
    if s >= 7:
        return "high"
    if s >= 4:
        return "medium"
    return "low" if s > 0 else "info"


PARSERS = {
    "semgrep": parse_semgrep,
    "bandit": parse_bandit,
    "gitleaks": parse_gitleaks,
    "osv-scanner": parse_osv,
}
