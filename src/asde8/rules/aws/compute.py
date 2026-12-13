"""Compute/load balancer rules for AWS."""

from __future__ import annotations

from typing import List

from ...engine.base import Rule
from ...framework import ism, refs
from ...models import Finding, RuleMetadata, Severity


def _is_legacy_tls_policy(policy: str) -> bool:
    lowered = policy.lower()
    # AWS legacy ELB policies predate TLS 1.2+ enforcement.
    return "2015" in lowered or "2016-08" in lowered


class AwsLbListenerTlsRule(Rule):
    metadata = RuleMetadata(
        rule_id="aws-elb-001",
        title="HTTPS/TLS listeners use a TLS 1.2+ security policy",
        description="Requires every HTTPS/TLS load balancer listener to set an ssl_policy of TLS 1.2 or higher.",
        severity=Severity.MEDIUM,
        cloud="aws",
        resource_types=["aws_lb_listener"],
        frameworks=refs(ism("ism-1139")),
        remediation="Set ssl_policy to a TLS 1.2+ policy such as ELBSecurityPolicy-TLS13-1-2-2021-06.",
    )

    def evaluate(self, ctx) -> List[Finding]:
        findings: List[Finding] = []
        for listener in ctx.by_type("aws_lb_listener"):
            proto = listener.attributes.get("protocol")
            if proto not in ("HTTPS", "TLS"):
                findings.append(self.skip(listener, f"Not a TLS listener ({proto})"))
                continue
            policy = listener.attributes.get("ssl_policy")
            if not policy:
                findings.append(self.fail(listener, "TLS listener has no ssl_policy set"))
            elif _is_legacy_tls_policy(str(policy)):
                findings.append(self.fail(listener, f"TLS policy predates TLS 1.2 ({policy})"))
            else:
                findings.append(self.passed(listener, f"TLS policy: {policy}"))
        return findings

