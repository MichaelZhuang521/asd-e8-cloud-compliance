"""Human-readable console report."""

from __future__ import annotations

from typing import List

from ..models import Finding, ScanSummary, Status


_SEV_ANSI = {
    "critical": "\033[1;31m",
    "high": "\033[31m",
    "medium": "\033[33m",
    "low": "\033[36m",
    "info": "\033[90m",
}
_RESET = "\033[0m"


def _sev(severity: str) -> str:
    return f"{_SEV_ANSI.get(severity, '')}{severity.upper()}{_RESET}"


def render_console(summary: ScanSummary, findings: List[Finding]) -> str:
    lines: List[str] = []
    lines.append("ASD Essential Eight + ISM Cloud Compliance - Scan Report")
    lines.append("=" * 62)
    lines.append(
        f"Engine: {summary.engine}   Cloud: {summary.cloud}   "
        f"Rules: {summary.rules_evaluated}   Resources: {summary.resources_seen}"
    )
    lines.append("")

    if summary.input_format == "terraform_config_json":
        lines.extend(["Input: unevaluated Terraform configuration JSON (limited source checks; not compliance assurance)", ""])

    failed = [f for f in findings if f.status is Status.FAIL]
    errored = [f for f in findings if f.status is Status.ERROR]
    skipped = [f for f in findings if f.status is Status.SKIP]
    passed = [f for f in findings if f.status is Status.PASS]

    if failed:
        lines.append(f"FAILURES ({len(failed)})")
        lines.append("-" * 62)
        for f in failed:
            lines.append(f"  [{_sev(f.severity.value)}] {f.rule_id}  {f.title}")
            lines.append(f"      {f.resource_address}")
            lines.append(f"      -> {f.message}")
        lines.append("")

    if errored:
        lines.append(f"ERRORS ({len(errored)})")
        lines.append("-" * 62)
        for f in errored:
            lines.append(f"  {f.rule_id}: {f.message}")
        lines.append("")

    if skipped:
        lines.append(f"SKIPPED ({len(skipped)})")
        lines.append("-" * 62)
        for f in skipped:
            lines.append(f"  {f.rule_id}  {f.resource_address}  {f.message}")
        lines.append("")

    if passed:
        lines.append(f"PASSED ({len(passed)})")
        lines.append("-" * 62)
        for f in passed:
            lines.append(f"  [ok] {f.rule_id}  {f.resource_address}")
        lines.append("")

    lines.append(
        f"Summary: {summary.passed} passed, {summary.failed} failed, "
        f"{summary.skipped} skipped, {summary.errored} errored"
    )
    return "\n".join(lines)

