"""Scanner orchestrator: run selected rules over normalised resources."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import List, Optional

from ..models import Finding, Resource, ScanSummary, Status
from .base import RuleContext
from .registry import RuleRegistry

logger = logging.getLogger(__name__)


class ScanError(RuntimeError):
    """Raised when a scan cannot be performed (bad input, provider error)."""


@dataclass
class ScanResult:
    """Findings plus metadata about the scan itself."""

    findings: List[Finding] = field(default_factory=list)
    rules_evaluated: int = 0
    resources_seen: int = 0
    input_format: str = ""


class Scanner:
    """Runs rules against resources and produces findings."""

    def __init__(self, registry: RuleRegistry):
        self.registry = registry

    def scan(
        self,
        resources: List[Resource],
        *,
        cloud: Optional[str] = None,
        engine: str = "static",
        rule_ids: Optional[List[str]] = None,
        skip_ids: Optional[List[str]] = None,
    ) -> ScanResult:
        rules = self.registry.select(
            cloud=cloud,
            engine=engine,
            rule_ids=rule_ids,
            skip_ids=skip_ids,
        )
        source_config = any(r.source_format == "terraform_config_json" for r in resources)
        if source_config and (engine != "static" or any(r.source_format != "terraform_config_json" for r in resources)):
            raise ScanError("configuration JSON cannot be mixed with evaluated resources")
        ctx = RuleContext(resources)
        findings: List[Finding] = []
        for rule in rules:
            try:
                if source_config:
                    from .config_review import evaluate_config_rule
                    evaluated = evaluate_config_rule(rule, ctx)
                else:
                    evaluated = rule.evaluate(ctx)
                for finding in evaluated:
                    finding.engine = engine
                    findings.append(finding)
            except Exception as exc:  # keep one bad rule from failing the scan
                logger.exception("Rule %s raised an exception", rule.metadata.rule_id)
                findings.append(
                    Finding(
                        rule_id=rule.metadata.rule_id,
                        title=rule.metadata.title,
                        severity=rule.metadata.severity,
                        status=Status.ERROR,
                        cloud=cloud or "unknown",
                        resource_type="-",
                        resource_address="-",
                        message=f"Rule raised an exception: {exc}",
                        frameworks=list(rule.metadata.frameworks),
                        remediation=rule.metadata.remediation,
                        engine=engine,
                    )
                )
        return ScanResult(
            findings=findings,
            rules_evaluated=len(rules),
            resources_seen=len(ctx),
            input_format="terraform_config_json" if source_config else "",
        )

    @staticmethod
    def summarize(result: ScanResult, *, engine: str = "static", cloud: Optional[str] = None) -> ScanSummary:
        summary = ScanSummary(engine=engine, cloud=cloud or "all")
        summary.rules_evaluated = result.rules_evaluated
        summary.resources_seen = result.resources_seen
        summary.input_format = result.input_format
        for f in result.findings:
            summary.total += 1
            if f.status is Status.PASS:
                summary.passed += 1
            elif f.status is Status.FAIL:
                summary.failed += 1
                summary.by_severity[f.severity.value] = (
                    summary.by_severity.get(f.severity.value, 0) + 1
                )
            elif f.status is Status.SKIP:
                summary.skipped += 1
            elif f.status is Status.ERROR:
                summary.errored += 1
        return summary

