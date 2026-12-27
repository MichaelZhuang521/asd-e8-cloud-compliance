"""Markdown report."""

from __future__ import annotations

from typing import List

from ..models import Finding, ScanSummary, Status


def render_markdown(summary: ScanSummary, findings: List[Finding]) -> str:
    lines: List[str] = []
    lines.append("# ASD Essential Eight + ISM Cloud Compliance Report")
    lines.append("")
    lines.append(
        f"- **Engine:** {summary.engine}  \n"
        f"- **Cloud:** {summary.cloud}  \n"
        f"- **Rules evaluated:** {summary.rules_evaluated}  \n"
        f"- **Resources:** {summary.resources_seen}"
    )
    lines.append("")
    lines.append(
        f"| Result | Count |\n|---|---|\n"
        f"| Failed | {summary.failed} |\n"
        f"| Passed | {summary.passed} |\n"
        f"| Skipped | {summary.skipped} |\n"
        f"| Errored | {summary.errored} |"
    )
    lines.append("")
    if summary.input_format == "terraform_config_json":
        lines.extend(["> Unevaluated Terraform configuration JSON: limited source checks, not compliance assurance.", ""])
    lines.append("## Findings")
    lines.append("")
    lines.append("| Severity | Rule | Resource | Message | Frameworks |")
    lines.append("|---|---|---|---|---|")
    for f in findings:
        if f.status not in (Status.FAIL, Status.ERROR):
            continue
        frameworks = ", ".join(str(fr) for fr in f.frameworks)
        lines.append(
            f"| {f.severity.value} | {f.rule_id} | `{f.resource_address}` | "
            f"{_escape(f.message)} | {frameworks} |"
        )
    lines.append("")
    return "\n".join(lines)


def _escape(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")

