"""Command-line interface: `dm-triage scan <path>` and `dm-triage tools`."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .cache import Cache
from .correlate import correlate
from .llm import LLMError, make_provider, triage
from .models import SEVERITIES, severity_rank
from .report import write_reports
from .runners import ANALYZERS, inventory, run_analyzer


def cmd_tools(_args) -> int:
    for an in ANALYZERS:
        print(f"{an.name:12s} {'available' if an.available() else 'missing'}")
    return 0


def cmd_scan(args) -> int:
    target = str(Path(args.path).resolve())
    if not Path(target).is_dir():
        print(f"error: {target} is not a directory", file=sys.stderr)
        return 2
    try:
        provider = make_provider("mock") if args.no_llm else make_provider(args.llm, args.model, args.base_url)
    except LLMError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    inv = inventory(target)
    langs = ", ".join(f"{k} ({v})" for k, v in inv.languages.most_common()) or "none detected"
    print(f"[*] {inv.files} files · languages: {langs} · lockfiles: {len(inv.lockfiles)}")

    wanted = {name.strip() for name in args.tools.split(",")} if args.tools is not None else None
    unknown = (wanted or set()) - {an.name for an in ANALYZERS}
    if unknown:
        print(f"error: unknown analyzers: {', '.join(sorted(unknown))}", file=sys.stderr)
        return 2
    findings, status = [], {}
    for an in ANALYZERS:
        if wanted and an.name not in wanted:
            continue
        if not an.applies(inv):
            status[an.name] = "skipped"
            continue
        print(f"[*] running {an.name} ...")
        res = run_analyzer(an, target, timeout=args.timeout, semgrep_config=args.semgrep_config)
        status[an.name] = res.status
        if res.status != "ok":
            print(f"    {res.status}: {res.detail}")
        else:
            print(f"    {len(res.findings)} raw findings")
        findings += res.findings

    raw = len(findings)
    findings = correlate(findings)
    floor = severity_rank(args.min_severity)
    findings = [f for f in findings if severity_rank(f.severity) >= floor]
    print(f"[*] {raw} raw -> {len(findings)} after correlation and severity filter")

    stats = {}
    if findings and not args.no_llm:
        cache = Cache(Path(args.out) / ".cache.sqlite")
        stats = triage(findings, target, provider, cache=cache, max_calls=args.max_llm)
        cache.close()
        print(f"[*] triage via {provider.name}: {stats}")

    meta = {"target": target, "version": __version__, "analyzers": status,
            "provider": "disabled" if args.no_llm else f"{provider.name} {provider.model}".strip(),
            "triage_stats": stats}
    paths = write_reports(args.out, findings, meta)
    print(f"[+] reports: {paths['markdown']}, {paths['json']}, {paths['sarif']}")

    # A failed or empty scan must never be mistaken for a clean scan.
    incomplete = any(state in {"missing", "failed"} for state in status.values())
    if not any(state == "ok" for state in status.values()) or (args.strict_analyzers and incomplete):
        print("[!] scan incomplete: inspect analyzer statuses in the report", file=sys.stderr)
        return 2
    if args.fail_on:
        gate = severity_rank(args.fail_on)
        # LLM verdicts are advisory, including false_positive from the mock.
        blocking = [f for f in findings if severity_rank(f.severity) >= gate]
        if blocking:
            print(f"[!] {len(blocking)} finding(s) at or above '{args.fail_on}'")
            return 1
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="dm-triage", description=__doc__)
    p.add_argument("--version", action="version", version=f"dm-triage {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("tools", help="show which analyzers are installed").set_defaults(func=cmd_tools)

    s = sub.add_parser("scan", help="scan a directory you are authorized to test")
    s.add_argument("path")
    s.add_argument("-o", "--out", default="dm-triage-out", help="output directory")
    s.add_argument("--tools", help="comma-separated subset, e.g. semgrep,bandit")
    s.add_argument("--semgrep-config", default="p/default")
    s.add_argument("--timeout", type=int, default=900, help="per-analyzer timeout (s)")
    s.add_argument("--min-severity", choices=SEVERITIES, default="low")
    s.add_argument("--llm", default="mock", help="mock | anthropic | openai")
    s.add_argument("--model", default="")
    s.add_argument("--base-url", default="", help="custom endpoint (OpenAI-compatible etc.)")
    s.add_argument("--max-llm", type=int, default=25, help="max LLM calls per run")
    s.add_argument("--no-llm", action="store_true", help="skip triage")
    s.add_argument("--fail-on", choices=SEVERITIES, help="exit 1 on findings at/above this level, regardless of verdict")
    s.add_argument("--strict-analyzers", action="store_true",
                   help="exit 2 if any applicable selected analyzer is missing or fails")
    s.set_defaults(func=cmd_scan)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
