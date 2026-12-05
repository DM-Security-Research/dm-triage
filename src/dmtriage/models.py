"""Unified finding model shared by every analyzer."""
from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field

SEVERITIES = ["info", "low", "medium", "high", "critical"]

_SEVERITY_MAP = {
    "critical": "critical",
    "error": "high",
    "high": "high",
    "warning": "medium",
    "moderate": "medium",
    "medium": "medium",
    "low": "low",
    "note": "low",
    "info": "info",
    "informational": "info",
    "none": "info",
}


def normalize_severity(value: str | None) -> str:
    return _SEVERITY_MAP.get(str(value or "").strip().lower(), "medium")


def severity_rank(value: str) -> int:
    return SEVERITIES.index(normalize_severity(value))


@dataclass
class Finding:
    tool: str
    rule_id: str
    title: str
    severity: str
    path: str
    line: int = 0
    message: str = ""
    cwe: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    # Every original (tool, rule, line) behind this finding, kept so merges can be audited
    origins: list[dict] = field(default_factory=list)
    # Filled in by the LLM triage stage
    verdict: str | None = None  # true_positive | false_positive | uncertain
    confidence: float | None = None
    rationale: str = ""
    fix: str = ""

    def __post_init__(self) -> None:
        self.severity = normalize_severity(self.severity)
        self.line = int(self.line or 0)
        self.cwe = sorted({c.upper().split(":")[0].strip() for c in self.cwe if c})
        if not self.sources:
            self.sources = [self.tool]
        if not self.origins:
            self.origins = [{"tool": self.tool, "rule_id": self.rule_id, "line": self.line}]

    @property
    def corroborated(self) -> bool:
        return len(set(self.sources)) > 1

    @property
    def fingerprint(self) -> str:
        raw = f"{self.path}|{self.line}|{self.rule_id}|{self.tool}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    def to_dict(self) -> dict:
        data = asdict(self)
        data["fingerprint"] = self.fingerprint
        data["corroborated"] = self.corroborated
        return data
