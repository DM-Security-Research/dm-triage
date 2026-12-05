# dm-triage

[![CI](https://github.com/DM-Security-Research/dm-triage/actions/workflows/ci.yml/badge.svg)](https://github.com/DM-Security-Research/dm-triage/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Run several static analyzers at once, merge what they agree on, and let an LLM triage each finding as a true or false positive — with a suggested fix.**

Static analysis tools are noisy: each one reports its own duplicates and false positives, and reviewing them by hand is the slowest part of a code audit. `dm-triage` is a small, dependency-free Python orchestrator that:

1. **Inventories** the target (languages, lockfiles) and runs only the analyzers that apply.
2. **Normalizes** Semgrep, Bandit, Gitleaks and OSV-Scanner output into one finding model.
3. **Correlates** findings conservatively across tools (same file, ±2 lines, compatible CWE) and ranks corroborated ones first.
4. **Triages** each finding with an LLM (Claude, any OpenAI-compatible API, or an offline mock), returning a verdict, confidence, rationale and fix.
5. **Reports** to Markdown, JSON and SARIF 2.1.0 (uploadable to GitHub code scanning), with a `--fail-on` gate for CI.

> ⚠️ Scan only code you own or are authorized to test. See [SECURITY.md](SECURITY.md).

## Quick start

```bash
pip install "git+https://github.com/DM-Security-Research/dm-triage#egg=dm-triage[analyzers]"
dm-triage tools                       # which analyzers are installed
dm-triage scan path/to/repo           # offline mock triage, no API key needed
```

Install [Gitleaks](https://github.com/gitleaks/gitleaks) and [OSV-Scanner](https://github.com/google/osv-scanner) to enable secret and dependency scanning; missing analyzers are skipped automatically.

### Triage with an LLM

```bash
export ANTHROPIC_API_KEY=...
dm-triage scan path/to/repo --llm anthropic                    # Claude

export OPENAI_API_KEY=...
dm-triage scan path/to/repo --llm openai --model gpt-4o-mini   # OpenAI
dm-triage scan path/to/repo --llm openai \
  --base-url https://openrouter.ai/api/v1 --model <model>      # any OpenAI-compatible API
```

Verdicts are cached in SQLite, and `--max-llm` caps the number of calls per run.

### Demo

```bash
dm-triage scan examples/vulnerable_app --semgrep-config examples/semgrep-rules.yml
```

Output: [examples/sample-report.md](examples/sample-report.md). Semgrep and Bandit independently flag the SQL injection and the `shell=True` command injection, so those two are merged and marked corroborated; the parameterized query is not flagged.

### CI

```yaml
- run: pip install "dm-triage[analyzers] @ git+https://github.com/DM-Security-Research/dm-triage"
- run: dm-triage scan . --no-llm --fail-on high -o dm-triage-out
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with: { sarif_file: dm-triage-out/results.sarif }
```

## Options

| Flag | Default | Purpose |
|---|---|---|
| `-o, --out` | `dm-triage-out` | Output directory |
| `--tools` | all | Subset, e.g. `semgrep,bandit` |
| `--semgrep-config` | `p/default` | Semgrep ruleset or local rules file |
| `--min-severity` | `low` | Drop findings below this level |
| `--llm` | `mock` | `mock`, `anthropic` or `openai` |
| `--model`, `--base-url` | — | Model and custom endpoint |
| `--max-llm` | `25` | Max LLM calls per run |
| `--no-llm` | off | Skip triage |
| `--fail-on` | off | Exit 1 on findings at/above a severity (false positives excluded) |

## Design notes

- **Privacy:** secret findings are never sent to the LLM, and secret values are never copied into reports.
- **Prompt injection:** source code is sent as delimited, untrusted data and the model is instructed to ignore instructions inside it. Verdicts are advisory: always review before acting.
- **Conservative merging:** findings with different CWEs stay separate even on the same line.
- **No runtime dependencies:** standard library only; analyzers are external CLIs.

## Development

```bash
pip install -e ".[dev]"
pytest
```

## Roadmap

- [ ] More analyzers (CodeQL, Slither, gosec, Brakeman)
- [ ] Data-flow context for the LLM (callers/callees of the flagged line)
- [ ] Published benchmark of LLM triage accuracy on labelled datasets
- [ ] GitHub Action wrapper

Contributions welcome: see [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE) © 2026 Cesar David Menendez · [dm-security-research.github.io](https://dm-security-research.github.io)
