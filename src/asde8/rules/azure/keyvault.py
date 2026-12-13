"""Key Vault rules for Azure."""

from __future__ import annotations

from typing import List

from ...engine.base import Rule
from ...framework import ism, refs
from ...models import Finding, RuleMetadata, Severity


class AzureKeyVaultProtectionRule(Rule):
    metadata = RuleMetadata(
        rule_id="azure-keyvault-001",
        title="Key Vaults enable purge protection and soft delete",
        description="Requires purge_protection_enabled = true and a soft delete retention of at least 7 days.",
        severity=Severity.HIGH,
        cloud="azure",
        resource_types=["azurerm_key_vault"],
        frameworks=refs(ism("ism-1080")),
        remediation="Set purge_protection_enabled = true and soft_delete_retention_days >= 7.",
    )

    def evaluate(self, ctx) -> List[Finding]:
        findings: List[Finding] = []
        for kv in ctx.by_type("azurerm_key_vault"):
            purge = kv.attributes.get("purge_protection_enabled") is True
            soft_days = kv.attributes.get("soft_delete_retention_days")
            soft_ok = soft_days is None or soft_days >= 7
            if purge and soft_ok:
                findings.append(self.passed(kv, "Purge protection and soft delete enabled"))
            else:
                findings.append(self.fail(kv, "Purge protection or soft delete is insufficient", purge_protection=purge, soft_delete_retention_days=soft_days))
        return findings

