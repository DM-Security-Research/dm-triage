# Correlation regression benchmark — v0.2.0 candidate

Measured on December 10, 2026. The same benchmark file was executed locally against the two correlation implementations and unchanged finding model. Git blob hashes were checked against GitHub before execution.

- Baseline: [`e26d6b155c12f8b55abf62b13fa918f9fa0f4337`](https://github.com/DM-Security-Research/dm-triage/commit/e26d6b155c12f8b55abf62b13fa918f9fa0f4337)
- Candidate: [`9e955711c353b5b981017a76658bff78d7f51846`](https://github.com/DM-Security-Research/dm-triage/commit/9e955711c353b5b981017a76658bff78d7f51846)
- Benchmark: [correlation.py](correlation.py), Git blob `1c54eea97f4d20167e70795251d95c7830917f7a`
- Baseline correlation blob: `fb21b95e2bee83c01cd32f8cfa7e23a3cdd30922`
- Candidate correlation blob: `42c1a909bb6b841d1f98a474d5722b09c54d4d89`
- Shared model blob: `7e008d4a01600b3004e7dac3047c91c4498338cb`

## Results

| Metric | Baseline 0.1.0 | Candidate 0.2.0 |
|---|---:|---:|
| Synthetic labeled scenarios | 10 | 10 |
| Raw findings | 23 | 23 |
| Exact cases | 7 | 10 |
| True merge pairs | 6 | 6 |
| False merge pairs | 6 | 0 |
| Missed merge pairs | 0 | 0 |
| Pairwise precision | 50% | 100% |
| Pairwise recall | 100% | 100% |
| Pairwise F1 | 66.67% | 100% |
| Origins conserved | 23/23 | 23/23 |

The three targeted regressions (same-tool rule bridge, line-window bridge, incompatible CWE bridge) each produced two erroneous merge pairs before and zero after. The seven other scenarios remained correct.

## Reproduce

From the candidate checkout:

```bash
git worktree add --detach ../dm-triage-v01 e26d6b155c12f8b55abf62b13fa918f9fa0f4337
python benchmarks/correlation.py --source ../dm-triage-v01/src
python benchmarks/correlation.py
```

The benchmark scores unordered pairs of raw findings that should belong to the same issue. Precision = correct merge pairs / predicted merge pairs; recall = correct merge pairs / expected merge pairs. Exact cases additionally require preservation of all fixture origins.

## CI evidence

- [Baseline run](https://github.com/DM-Security-Research/dm-triage/actions/runs/48639607528): 17 tests passed on Python 3.12.
- [Candidate run](https://github.com/DM-Security-Research/dm-triage/actions/runs/48639964333): 31 tests passed on each of Python 3.10, 3.12 and 3.13; analyzer demo succeeded.
- Demo log: 7 raw findings, 5 after correlation and severity filtering, 5 mock calls, zero mock errors, three report formats generated.

## Limitations

This is a small, author-defined synthetic regression corpus, not an independent benchmark. Some constructed tool/CWE combinations exercise the unified model rather than realistic parser outputs. It measures grouping correctness, not vulnerability detection, false-positive adjudication, scanner recall, model accuracy or production performance. The mock is not an LLM. No external model or API was used for the benchmark. The composite action was added but not exercised by this CI run; the existing demo used the CLI. No PyPI package or release tag has been published. Proximity-based correlation can still incorrectly merge or split ambiguous real findings. Further work should use independently labeled real-world findings and test the action itself.
