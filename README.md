# dm-triage

[![CI](https://github.com/DM-Security-Research/dm-triage/actions/workflows/ci.yml/badge.svg)](https://github.com/DM-Security-Research/dm-triage/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Run several static analyzers at once, merge what they agree on, and let an LLM triage each finding as a true or false positive — with a suggested fix.**

Static analysis tools are noisy: each one reports its own duplicates and false positives, and reviewing them by hand is the slowest part of a code audit. `dm-triage` is a small, dependency-free Python orchestrator that:

1. **Inventories** the target (languages, lockfiles) and runs only the analyzers that apply.
2. **Normalizes** Semgrep, Bandit, Gitleaks and OSV-Scanner output into one finding model.
3. **Correlates** findings conservatively across tools (same file, ±2 lines, compatible CWE) and ranks corroborated ones first.
4. **Triages** each finding with an LLM (Claude, any OpenAI-compatible API, or an offline mock), returning a verdict, confidence, rationale and fix.
5. **Reports** to Markdown, JSON and SARIF 2.1.0 (uploadable to GitHub code scanning), with a `--fail-on` gate for CI (LLM verdicts never suppress the gate).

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

Verdicts are cached in SQLite by target, request contents, model and endpoint, and `--max-llm` caps the number of calls per run. Cache v2 intentionally does not reuse old location-only entries.

### Demo

```bash
dm-triage scan examples/vulnerable_app --semgrep-config examples/semgrep-rules.yml
```

Output: [examples/sample-report.md](examples/sample-report.md). Semgrep and Bandit independently flag the SQL injection and the `shell=True` command injection, so those two are merged and marked corroborated; the parameterized query is not flagged.

### CI

```yaml
- run: pip install "dm-triage[analyzers] @ git+https://github.com/DM-Security-Research/dm-triage"
- run: dm-triage scan . --tools semgrep,bandit --no-llm --strict-analyzers --fail-on high -o dm-triage-out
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
| `--fail-on` | off | Exit 1 on findings at/above a severity, regardless of LLM verdict |
| `--strict-analyzers` | off | Exit 2 if an applicable selected analyzer is missing or fails |

## How correlation works (and its trade-offs)

Two findings are merged only if they are in the same file, within ±2 lines, and:

- they come from the **same tool and rule** (a duplicate), or
- they come from **different tools** that share a CWE (or one reports no CWE).

Every raw member of a cluster must be compatible with every other member. A third finding can no longer bridge different rules, incompatible CWEs, or lines more than two apart. Two different rules from the same tool are **never** merged, even on adjacent lines with the same CWE: that is two observations, not independent confirmation. Each merged finding keeps every original `(tool, rule, line)` in `origins` (shown as "Merged from" in the Markdown report and in the SARIF properties), so any merge can be audited. Output is deterministic and does not depend on analyzer order; tests shuffle inputs and shift line numbers to check this.

Known limits: the ±2 line window is a heuristic; complete-link grouping is deterministic but does not prove a shared root cause. Ambiguous compatible clusters can still be overmerged or split. Two genuinely different issues on adjacent lines reported by different tools with the same CWE will still be merged; a real issue reported 3+ lines apart by two tools will not be. If you hit a case like this, please open an issue with the two findings.

## Design notes

- **Privacy:** Gitleaks secret findings are not sent to the LLM, and the Gitleaks parser does not copy the Secret or Match fields. Source context resolved outside the scan root is withheld. Other source excerpts and analyzer messages may still contain sensitive data; use `--no-llm` for confidential scans or an approved provider.
- **Prompt injection:** source code is sent as delimited, untrusted data and the model is instructed to ignore instructions inside it. Verdicts are advisory: always review before acting.
- **Conservative merging:** see above. Different CWEs, or different rules from one tool, stay separate.
- **No runtime dependencies:** standard library only; analyzers are external CLIs.

## v0.2.0: measurable regression benchmark

A small synthetic corpus of 10 labeled scenarios (23 raw findings) tests pairwise
merge precision/recall, exact clusters and conservation of origins. It includes
three transitive-merge regressions and normal agreement/negative controls.

```bash
python benchmarks/correlation.py
git worktree add --detach ../dm-triage-v01 e26d6b155c12f8b55abf62b13fa918f9fa0f4337
python benchmarks/correlation.py --source ../dm-triage-v01/src
```

Measured on the baseline and v0.2.0 candidate:

| Metric | v0.1.0 | v0.2.0 |
|---|---:|---:|
| Exact clusters (cases) | 7/10 | 10/10 |
| Pairwise precision | 50% | 100% |
| Pairwise recall | 100% | 100% |
| False merge pairs | 6 | 0 |
| Pytest cases | 17 | 31 |

See [benchmark results and limitations](benchmarks/RESULTS.md) for the exact revisions and CI evidence.

The corpus is deliberately targeted and is **not** evidence of real-world LLM
accuracy, scanner recall, or general vulnerability detection quality. The mock
provider is a demo heuristic, not a security verdict.

CI exit codes: 0 = no configured gate violation and at least one analyzer
succeeded; 1 = severity gate violation; 2 = invalid configuration or incomplete
scan (zero successful analyzers, or a missing/failed applicable analyzer in
strict mode). Reports retain analyzer statuses. Select only installed tools
with `--tools` if using strict mode.

The composite action in `action.yml` runs offline triage with Semgrep/Bandit by
default (Semgrep rules may require network access). Use a reviewed commit SHA
when referencing it from another repository.

## Development

```bash
pip install -e ".[dev]"
pytest
```

## Roadmap

- [ ] More analyzers (CodeQL, Slither, gosec, Brakeman)
- [ ] Data-flow context for the LLM (callers/callees of the flagged line)
- [ ] Independent benchmark of LLM triage accuracy on labeled datasets
- [x] Initial synthetic correlation regression benchmark
- [x] Composite GitHub Action wrapper

Contributions welcome: see [CONTRIBUTING.md](CONTRIBUTING.md).

## Acknowledgments

- Thanks to a reviewer on r/SideProject, who suggested testing nearby same-CWE findings that are really distinct, shuffling input order and shifting line numbers to check determinism, keeping each tool's original rule and location on merged findings, and documenting the trade-offs. This led to the stricter, auditable correlation in v0.1.x.

## License

[MIT](LICENSE) © 2026 Cesar David Menendez · [dm-security-research.github.io](https://dm-security-research.github.io)
