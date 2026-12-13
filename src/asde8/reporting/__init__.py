"""Report renderers for scan results."""

from __future__ import annotations

from typing import List

from ..models import Finding, ScanSummary, severity_rank


def sort_findings(findings: List[Finding]) -> List[Finding]:
    """Order findings by severity (most severe first), then rule id."""

    return sorted(
        findings,
        key=lambda f: (severity_rank(f.severity), f.rule_id, f.resource_address),
    )


def render(summary: ScanSummary, findings: List[Finding], fmt: str) -> str:
    ordered = sort_findings(findings)
    if fmt == "console":
        from .console import render_console

        return render_console(summary, ordered)
    if fmt == "json":
        from .json_report import render_json

        return render_json(summary, ordered)
    if fmt == "sarif":
        from .sarif import render_sarif

        return render_sarif(summary, ordered)
    if fmt == "markdown":
        from .markdown import render_markdown

        return render_markdown(summary, ordered)
    raise ValueError(f"unknown report format: {fmt}")

