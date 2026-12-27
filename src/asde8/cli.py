"""Command-line interface."""

from __future__ import annotations

import argparse
import sys
from typing import List, Optional

from . import __version__
from .engine.scanner import ScanError, Scanner
from .models import ScanSummary, Severity, Status, severity_rank
from .providers.static import load_static
from .providers.live import load_live
from .reporting import render
from .rules import build_registry


_SEVERITIES = [s.value for s in Severity]


def _add_scan_parser(subparsers) -> None:
    p = subparsers.add_parser("scan", help="Run compliance checks")
    p.add_argument("--engine", choices=["static", "live"], default="static", help="Scan engine (default: static)")
    p.add_argument("--cloud", choices=["aws", "azure", "all"], default="all", help="Cloud(s) to scan (default: all)")
    p.add_argument("--input", help="Terraform plan/state or configuration JSON, a .tf file, or a directory (static engine)")
    p.add_argument("--profile", help="AWS profile (live engine)")
    p.add_argument("--region", help="AWS region (live engine)")
    p.add_argument("--subscription-id", help="Azure subscription id (live engine)")
    p.add_argument("--format", choices=["console", "json", "sarif", "markdown"], default="console")
    p.add_argument("--output", help="Write the report to a file instead of stdout")
    p.add_argument("--min-severity", choices=_SEVERITIES, help="Only include findings at or above this severity")
    p.add_argument("--rule", action="append", default=[], help="Run only this rule (repeatable)")
    p.add_argument("--skip", action="append", default=[], help="Skip this rule (repeatable)")
    p.add_argument("--fail-on", choices=["critical", "high", "medium", "low"], help="Exit non-zero if a failure at this severity or higher is found")
    p.set_defaults(func=_cmd_scan)


def _add_list_parser(subparsers) -> None:
    p = subparsers.add_parser("list-rules", help="List available rules")
    p.add_argument("--cloud", choices=["aws", "azure", "all"], default="all")
    p.set_defaults(func=_cmd_list_rules)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="asde8",
        description="Automated AWS/Azure compliance checks against the ASD Essential Eight and ACSC ISM cloud controls.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command")
    _add_scan_parser(subparsers)
    _add_list_parser(subparsers)
    return parser


def _filter_severity(findings, min_severity: Optional[str]):
    if not min_severity:
        return findings
    threshold = severity_rank(Severity(min_severity))
    return [f for f in findings if severity_rank(f.severity) <= threshold]


def _cmd_scan(args) -> int:
    scanner = Scanner(build_registry())
    all_findings = []
    rules_evaluated = 0
    resources_seen = 0
    input_format = ""

    if args.engine == "static":
        if not args.input:
            print("error: --input is required for the static engine", file=sys.stderr)
            return 2
        try:
            resources = load_static(args.input)
        except (ScanError, OSError, UnicodeError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        cloud_filter = None if args.cloud == "all" else args.cloud
        resources = [r for r in resources if r.cloud in ("aws", "azure") and
                     (cloud_filter is None or r.cloud == cloud_filter)]
        if not resources:
            print("error: no recognized resource declarations for the selected cloud; scan not performed", file=sys.stderr)
            return 2
        result = scanner.scan(
            resources,
            cloud=cloud_filter,
            engine="static",
            rule_ids=args.rule or None,
            skip_ids=args.skip or None,
        )
        all_findings.extend(result.findings)
        rules_evaluated = result.rules_evaluated
        resources_seen = result.resources_seen
        input_format = result.input_format
    else:
        clouds: List[str] = ["aws", "azure"] if args.cloud == "all" else [args.cloud]
        for cloud in clouds:
            kwargs = {}
            if args.profile:
                kwargs["profile"] = args.profile
            if args.region:
                kwargs["region"] = args.region
            if args.subscription_id:
                kwargs["subscription_id"] = args.subscription_id
            try:
                resources = load_live(cloud, **kwargs)
            except ScanError as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 2
            result = scanner.scan(
                resources,
                cloud=cloud,
                engine="live",
                rule_ids=args.rule or None,
                skip_ids=args.skip or None,
            )
            all_findings.extend(result.findings)
            rules_evaluated += result.rules_evaluated
            resources_seen += result.resources_seen

    all_findings = _filter_severity(all_findings, args.min_severity)

    combined = ScanSummary(
        engine=args.engine,
        cloud=args.cloud,
        resources_seen=resources_seen,
        rules_evaluated=rules_evaluated,
        input_format=input_format,
    )
    for f in all_findings:
        combined.total += 1
        if f.status is Status.PASS:
            combined.passed += 1
        elif f.status is Status.FAIL:
            combined.failed += 1
            combined.by_severity[f.severity.value] = combined.by_severity.get(f.severity.value, 0) + 1
        elif f.status is Status.SKIP:
            combined.skipped += 1
        elif f.status is Status.ERROR:
            combined.errored += 1

    output = render(combined, all_findings, args.format)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(output + "\n")
        print(f"Report written to {args.output}", file=sys.stderr)
    else:
        print(output)

    if args.fail_on:
        if input_format == "terraform_config_json" and (combined.errored or not (combined.passed or combined.failed)):
            print("error: source check errors or no conclusive configuration JSON checks; use an evaluated plan/state", file=sys.stderr)
            return 2
        threshold = severity_rank(Severity(args.fail_on))
        failures = [f for f in all_findings if f.status.value == "fail" and severity_rank(f.severity) <= threshold]
        if failures:
            return 1
    return 0


def _cmd_list_rules(args) -> int:
    registry = build_registry()
    print(f"{'ID':<22} {'CLOUD':<7} {'SEVERITY':<10} TITLE")
    print("-" * 100)
    for rule in registry.select(cloud=None if args.cloud == "all" else args.cloud):
        m = rule.metadata
        print(f"{m.rule_id:<22} {m.cloud:<7} {m.severity.value:<10} {m.title}")
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_help()
        return 0
    return args.func(args)

