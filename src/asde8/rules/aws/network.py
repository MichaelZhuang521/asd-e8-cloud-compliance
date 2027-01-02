"""Conservative static VPC flow-log declaration review."""

from __future__ import annotations

import re
from typing import List

from ...engine.base import Rule
from ...framework import ism, refs
from ...models import Finding, RuleMetadata, Severity

_VPC_ID = re.compile(r"vpc-(?:[0-9a-f]{8}|[0-9a-f]{17})")


def _expanded(resource):
    return not any(k in resource.attributes for k in ("count", "for_each"))


def _matches(value, vpc):
    if not isinstance(value, str) or not _expanded(vpc):
        return False
    ref = vpc.address + ".id"
    if value == "${" + ref + "}":
        return True
    if vpc.source_format == "terraform_config_json":
        return False
    if value == ref:
        return True
    identity = vpc.attributes.get("id")
    return isinstance(identity, str) and _VPC_ID.fullmatch(identity) is not None and value == identity


def review_vpc_flow_logs(rule, ctx, vpc):
    """Verify an exact, explicitly declared ALL flow log, not actual delivery."""
    scope = ("Source only: " if vpc.source_format == "terraform_config_json"
             else "Declaration only: ")
    if not _expanded(vpc):
        return rule.skip(vpc, scope + "VPC instance scope is unresolved")
    matches = [f for f in ctx.by_type("aws_flow_log")
               if _matches(f.attributes.get("vpc_id"), vpc)]
    if not matches:
        return rule.skip(vpc, scope + "no exact VPC flow log in supplied evidence; external state is unknown")
    verified = []
    uncertain = False
    for flow in matches:
        if (not _expanded(flow)
                or sum(_matches(flow.attributes.get("vpc_id"), r)
                       for r in ctx.by_type("aws_vpc")) != 1):
            uncertain = True
            continue
        # A subnet/interface/TGW log is not a VPC log. Null fields from
        # evaluated provider output are harmless, other values are ambiguous.
        if any(flow.attributes.get(k) is not None for k in (
            "subnet_id", "eni_id", "transit_gateway_id", "transit_gateway_attachment_id"
        )):
            uncertain = True
            continue
        traffic_type = flow.attributes.get("traffic_type")
        if traffic_type == "ALL":
            return rule.passed(vpc, scope + "exact VPC flow log declares ALL traffic via " + flow.address)
        if traffic_type not in ("ACCEPT", "REJECT"):
            uncertain = True
        else:
            verified.append(flow.address)
    if uncertain or not verified:
        return rule.skip(vpc, scope + "flow-log identity, instance scope or traffic type is unresolved")
    return rule.fail(vpc, scope + "linked flow logs do not declare ALL traffic",
                     flow_log_addresses=verified)


class AwsVpcFlowLogsRule(Rule):
    metadata = RuleMetadata(
        rule_id="aws-vpc-001",
        title="VPC flow logs declare ALL traffic",
        description="Exact VPC flow-log declaration evidence supports network monitoring; it does not prove delivery or centralised logging.",
        severity=Severity.MEDIUM,
        cloud="aws",
        resource_types=["aws_vpc"],
        frameworks=refs(ism("ism-1405")),
        remediation='Declare an exact VPC-targeted aws_flow_log with traffic_type = "ALL" and separately verify delivery.',
        engines=["static"],
    )

    def evaluate(self, ctx) -> List[Finding]:
        return [review_vpc_flow_logs(self, ctx, vpc) for vpc in ctx.by_type("aws_vpc")]
