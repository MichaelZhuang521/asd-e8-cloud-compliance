"""VPC network rules for AWS."""

from __future__ import annotations

from typing import List

from ...engine.base import Rule
from ...framework import ism, refs
from ...models import Finding, RuleMetadata, Severity
from ..common import ref_matches


class AwsVpcFlowLogsRule(Rule):
    metadata = RuleMetadata(
        rule_id="aws-vpc-001",
        title="VPC flow logs are enabled",
        description="VPC flow logs capture network traffic metadata, supporting ISM centralised event logging and network monitoring.",
        severity=Severity.MEDIUM,
        cloud="aws",
        resource_types=["aws_vpc"],
        frameworks=refs(ism("ism-1405"), ism("ism-1182")),
        remediation="Attach an aws_flow_log with traffic_type = \"ALL\" to every VPC.",
    )

    def evaluate(self, ctx) -> List[Finding]:
        findings: List[Finding] = []
        vpcs = ctx.by_type("aws_vpc")
        flow_logs = ctx.by_type("aws_flow_log")
        for vpc in vpcs:
            matched = [fl for fl in flow_logs if ref_matches(fl.attributes.get("vpc_id"), vpc, ("id",))]
            if matched:
                findings.append(self.passed(vpc, "VPC has a flow log"))
            else:
                findings.append(self.fail(vpc, "No aws_flow_log targets this VPC"))
        return findings

