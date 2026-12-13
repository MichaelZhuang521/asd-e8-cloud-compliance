"""Identity / MFA rules for Azure."""

from __future__ import annotations

from typing import List

from ...engine.base import Rule
from ...framework import e8, ism, refs
from ...models import Finding, RuleMetadata, Severity
from ..common import as_list


class AzureMfaRule(Rule):
    metadata = RuleMetadata(
        rule_id="azure-mfa-001",
        title="Conditional access requires MFA for privileged accounts",
        description="Requires conditional access policies that enforce MFA for privileged roles (requires Microsoft Graph data).",
        severity=Severity.HIGH,
        cloud="azure",
        resource_types=["azuread_conditional_access_policy"],
        frameworks=refs(e8(7), ism("ism-1401")),
        engines=["live"],
        remediation="Create a Conditional Access policy requiring MFA for directory roles.",
    )

    def evaluate(self, ctx) -> List[Finding]:
        findings: List[Finding] = []
        for policy in ctx.by_type("azuread_conditional_access_policy"):
            grants = as_list(policy.attributes.get("grant_controls")) + as_list(policy.attributes.get("grant"))
            requires_mfa = any("mfa" in str(g).lower() for g in grants)
            if requires_mfa:
                findings.append(self.passed(policy, "Policy requires MFA"))
            else:
                findings.append(self.fail(policy, "Conditional access policy does not require MFA"))
        return findings

