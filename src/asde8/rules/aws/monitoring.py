"""Monitoring and logging rules for AWS."""

from __future__ import annotations

from typing import List

from ...engine.base import Rule
from ...framework import ism, refs
from ...models import Finding, RuleMetadata, Severity
from ..common import synthetic_resource


class AwsCloudTrailRule(Rule):
    metadata = RuleMetadata(
        rule_id="aws-cloudtrail-001",
        title="CloudTrail is multi-region with log file validation",
        description="Requires at least one CloudTrail trail with multi-region logging and log file validation enabled.",
        severity=Severity.HIGH,
        cloud="aws",
        resource_types=["aws_cloudtrail"],
        frameworks=refs(ism("ism-1405")),
        remediation="Enable a multi-region CloudTrail with enable_log_file_validation = true.",
    )

    def evaluate(self, ctx) -> List[Finding]:
        trails = ctx.by_type("aws_cloudtrail")
        if not trails:
            return [self.fail(synthetic_resource("aws", "aws_cloudtrail"), "No CloudTrail trail found")]
        findings: List[Finding] = []
        for trail in trails:
            multi = trail.attributes.get("is_multi_region_trail") is True
            validation = trail.attributes.get("enable_log_file_validation") is True
            logging = trail.attributes.get("enable_logging") is not False
            if multi and validation and logging:
                findings.append(self.passed(trail, "Multi-region with log file validation"))
            else:
                findings.append(
                    self.fail(
                        trail,
                        "CloudTrail configuration is insufficient",
                        multi_region=multi,
                        log_file_validation=validation,
                        logging=logging,
                    )
                )
        return findings

