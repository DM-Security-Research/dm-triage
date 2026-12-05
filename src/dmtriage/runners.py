"""Target inventory and analyzer execution."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from .parsers import PARSERS

LANG_BY_EXT = {
    ".py": "python", ".js": "javascript", ".jsx": "javascript", ".ts": "typescript",
    ".tsx": "typescript", ".go": "go", ".java": "java", ".kt": "kotlin", ".rb": "ruby",
    ".php": "php", ".rs": "rust", ".c": "c", ".h": "c", ".cpp": "cpp", ".cs": "csharp",
    ".sol": "solidity", ".swift": "swift", ".scala": "scala",
}
LOCKFILES = {
    "requirements.txt", "poetry.lock", "Pipfile.lock", "uv.lock", "package-lock.json",
    "yarn.lock", "pnpm-lock.yaml", "go.mod", "go.sum", "Cargo.lock", "Gemfile.lock",
    "composer.lock", "pom.xml", "gradle.lockfile",
}
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".tox"}


@dataclass
class Inventory:
    languages: Counter
    lockfiles: list[str]
    files: int


def inventory(root: str) -> Inventory:
    langs: Counter = Counter()
    locks: list[str] = []
    files = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            files += 1
            lang = LANG_BY_EXT.get(Path(name).suffix.lower())
            if lang:
                langs[lang] += 1
            if name in LOCKFILES:
                locks.append(str(Path(dirpath, name).relative_to(root)))
    return Inventory(langs, locks, files)


@dataclass
class Analyzer:
    name: str
    binary: str

    def available(self) -> bool:
        return shutil.which(self.binary) is not None

    def applies(self, inv: Inventory) -> bool:
        if self.name == "bandit":
            return inv.languages.get("python", 0) > 0
        if self.name == "osv-scanner":
            return bool(inv.lockfiles)
        return True

    def command(self, target: str, report: str, semgrep_config: str) -> list[str]:
        if self.name == "semgrep":
            return ["semgrep", "scan", "--config", semgrep_config, "--json", "--quiet",
                    "--metrics=off", "--output", report, target]
        if self.name == "bandit":
            return ["bandit", "-r", target, "-f", "json", "-q", "-o", report]
        if self.name == "gitleaks":
            return ["gitleaks", "detect", "--no-git", "--redact", "--no-banner",
                    "--source", target, "--report-format", "json", "--report-path", report]
        if self.name == "osv-scanner":
            return ["osv-scanner", "scan", "source", "--format", "json",
                    "--output", report, "-r", target]
        raise ValueError(self.name)


ANALYZERS = [Analyzer("semgrep", "semgrep"), Analyzer("bandit", "bandit"),
             Analyzer("gitleaks", "gitleaks"), Analyzer("osv-scanner", "osv-scanner")]


@dataclass
class RunResult:
    analyzer: str
    status: str  # ok | skipped | missing | failed
    findings: list
    detail: str = ""


def run_analyzer(an: Analyzer, target: str, timeout: int = 900,
                 semgrep_config: str = "p/default") -> RunResult:
    if not an.available():
        return RunResult(an.name, "missing", [], f"'{an.binary}' not found in PATH")
    with tempfile.TemporaryDirectory() as tmp:
        report = os.path.join(tmp, "report.json")
        try:
            proc = subprocess.run(an.command(target, report, semgrep_config),
                                  capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return RunResult(an.name, "failed", [], f"timeout after {timeout}s")
        # Most analyzers exit non-zero when they find issues, so judge by the report.
        if not os.path.exists(report) or os.path.getsize(report) == 0:
            if proc.returncode == 0:
                return RunResult(an.name, "ok", [])
            return RunResult(an.name, "failed", [], (proc.stderr or proc.stdout)[-400:])
        try:
            with open(report, encoding="utf-8") as fh:
                data = json.load(fh)
        except json.JSONDecodeError as exc:
            return RunResult(an.name, "failed", [], f"invalid JSON: {exc}")
    findings = PARSERS[an.name](data, root=target)
    return RunResult(an.name, "ok", findings)
