# Changelog

## 0.2.0 — candidate

- Require complete-link compatibility during correlation; preserve inputs.
- Key triage cache by actual prompt, target, provider, model and endpoint.
- Withhold source context outside the scan root (including symlink targets).
- Treat all LLM verdicts as advisory for CI severity gates.
- Reject zero-success scans and unknown analyzers; add strict analyzer mode.
- Normalize relative analyzer paths and handle non-finite confidence.
- Add labeled synthetic correlation benchmark, regression tests and composite action.

This is a release candidate. No package has been published to PyPI.
