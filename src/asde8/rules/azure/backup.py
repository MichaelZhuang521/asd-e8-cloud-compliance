"""Backup rules for Azure."""

from __future__ import annotations

from typing import List

from ...engine.base import Rule
from ...framework import e8, ism, refs
from ...models import Finding, RuleMetadata, Severity
from ..common import synthetic_resource


class AzureBackupVaultRule(Rule):
    metadata = RuleMetadata(
        rule_id="azure-backup-001",
        title="Recovery Services vaults are defined",
        description="Requires at least one Recovery Services vault, supporting Essential Eight 'regular backups'.",
        severity=Severity.MEDIUM,
        cloud="azure",
        resource_types=["azurerm_recovery_services_vault"],
        frameworks=refs(e8(8), ism("ism-0119")),
        remediation="Define an azurerm_recovery_services_vault and back up critical resources.",
    )

    def evaluate(self, ctx) -> List[Finding]:
        vaults = ctx.by_type("azurerm_recovery_services_vault")
        if not vaults:
            return [self.fail(synthetic_resource("azure", "azurerm_recovery_services_vault"), "No Recovery Services vault found")]
        return [self.passed(v, "Recovery Services vault defined") for v in vaults]

