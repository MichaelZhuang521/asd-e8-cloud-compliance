"""Security group rules for AWS."""

from __future__ import annotations

from typing import List

from ...engine.base import Rule
from ...framework import ism, refs
from ...models import Finding, RuleMetadata, Severity
from ..common import SENSITIVE_PORTS, as_list, is_open_cidr, protocol_is_all, to_int


def _rule_open_to_sensitive(rule: dict) -> bool:
    """True if a security group rule opens a sensitive port to the internet."""

    cidrs = as_list(rule.get("cidr_blocks")) + as_list(rule.get("ipv6_cidr_blocks"))
    if not any(is_open_cidr(c) for c in cidrs):
        return False
    if protocol_is_all(rule.get("protocol")):
        return True
    from_port = to_int(rule.get("from_port"))
    to_port = to_int(rule.get("to_port"))
    if to_port < from_port:
        from_port, to_port = to_port, from_port
    return bool(set(range(from_port, to_port + 1)) & SENSITIVE_PORTS)


class AwsSecurityGroupOpenIngressRule(Rule):
    metadata = RuleMetadata(
        rule_id="aws-sg-001",
        title="Security groups do not expose sensitive ports to the internet",
        description="Detects ingress rules that allow 0.0.0.0/0 or ::/0 to management or database ports.",
        severity=Severity.HIGH,
        cloud="aws",
        resource_types=["aws_security_group"],
        frameworks=refs(ism("ism-1182"), ism("ism-0520")),
        remediation="Restrict ingress sources to specific CIDRs or security groups; never expose SSH/RDP/database ports to 0.0.0.0/0.",
    )

    def evaluate(self, ctx) -> List[Finding]:
        findings: List[Finding] = []
        for sg in ctx.by_type("aws_security_group"):
            bad = [r for r in as_list(sg.attributes.get("ingress")) if _rule_open_to_sensitive(r)]
            if bad:
                findings.append(
                    self.fail(
                        sg,
                        f"{len(bad)} ingress rule(s) expose sensitive ports to the internet",
                        ingress=bad,
                    )
                )
            else:
                findings.append(self.passed(sg, "No internet-exposed sensitive ingress rules"))
        return findings


class AwsSecurityGroupOpenEgressRule(Rule):
    metadata = RuleMetadata(
        rule_id="aws-sg-002",
        title="Security groups do not allow unrestricted egress",
        description="Detects egress rules allowing all protocols to 0.0.0.0/0 or ::/0.",
        severity=Severity.MEDIUM,
        cloud="aws",
        resource_types=["aws_security_group"],
        frameworks=refs(ism("ism-1182")),
        remediation="Restrict egress to required destinations only (ISM-1182: limit traffic flow to what is required).",
    )

    def evaluate(self, ctx) -> List[Finding]:
        findings: List[Finding] = []
        for sg in ctx.by_type("aws_security_group"):
            bad = []
            for rule in as_list(sg.attributes.get("egress")):
                cidrs = as_list(rule.get("cidr_blocks")) + as_list(rule.get("ipv6_cidr_blocks"))
                if protocol_is_all(rule.get("protocol")) and any(is_open_cidr(c) for c in cidrs):
                    bad.append(rule)
            if bad:
                findings.append(self.fail(sg, "Unrestricted egress (all protocols to the internet)", egress=bad))
            else:
                findings.append(self.passed(sg))
        return findings


class AwsSecurityGroupRuleOpenIngressRule(Rule):
    metadata = RuleMetadata(
        rule_id="aws-sg-003",
        title="Standalone security group rules do not expose sensitive ports",
        description="Same check as aws-sg-001, but for resources declared as separate aws_security_group_rule blocks.",
        severity=Severity.HIGH,
        cloud="aws",
        resource_types=["aws_security_group_rule"],
        frameworks=refs(ism("ism-1182")),
        remediation="Restrict source CIDRs on standalone ingress rules.",
    )

    def evaluate(self, ctx) -> List[Finding]:
        findings: List[Finding] = []
        for rule_res in ctx.by_type("aws_security_group_rule"):
            if rule_res.attributes.get("type") != "ingress":
                findings.append(self.passed(rule_res, "Egress rule"))
                continue
            if _rule_open_to_sensitive(rule_res.attributes):
                findings.append(self.fail(rule_res, "Sensitive port exposed to the internet"))
            else:
                findings.append(self.passed(rule_res))
        return findings

