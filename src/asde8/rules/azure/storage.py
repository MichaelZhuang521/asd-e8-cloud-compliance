"""Storage account rules for Azure."""

from __future__ import annotations

from typing import List

from ...engine.base import Rule
from ...framework import ism, refs
from ...models import Finding, RuleMetadata, Severity


class AzureStorageTlsRule(Rule):
    metadata = RuleMetadata(
        rule_id="azure-storage-001",
        title="Storage accounts require TLS 1.2 or higher",
        description="Requires min_tls_version = TLS1_2 (or TLS1_3) on storage accounts.",
        severity=Severity.HIGH,
        cloud="azure",
        resource_types=["azurerm_storage_account"],
        frameworks=refs(ism("ism-1139")),
        remediation="Set min_tls_version = \"TLS1_2\" on azurerm_storage_account.",
    )

    def evaluate(self, ctx) -> List[Finding]:
        findings: List[Finding] = []
        for sa in ctx.by_type("azurerm_storage_account"):
            tls = sa.attributes.get("min_tls_version")
            if tls in ("TLS1_2", "TLS1_3"):
                findings.append(self.passed(sa, f"min_tls_version={tls}"))
            else:
                findings.append(self.fail(sa, f"min_tls_version is {tls or 'not set'} (requires TLS1_2 or higher)"))
        return findings


class AzureStorageBlobPublicRule(Rule):
    metadata = RuleMetadata(
        rule_id="azure-storage-002",
        title="Storage accounts disallow public blob access",
        description="Requires allow_blob_public_access = false.",
        severity=Severity.HIGH,
        cloud="azure",
        resource_types=["azurerm_storage_account"],
        frameworks=refs(ism("ism-0520")),
        remediation="Set allow_blob_public_access = false on azurerm_storage_account.",
    )

    def evaluate(self, ctx) -> List[Finding]:
        findings: List[Finding] = []
        for sa in ctx.by_type("azurerm_storage_account"):
            if sa.attributes.get("allow_blob_public_access") is False:
                findings.append(self.passed(sa, "Public blob access disabled"))
            else:
                findings.append(self.fail(sa, "Public blob access is allowed"))
        return findings


class AzureStorageHttpsRule(Rule):
    metadata = RuleMetadata(
        rule_id="azure-storage-003",
        title="Storage accounts enforce HTTPS-only traffic",
        description="Requires enable_https_traffic_only = true.",
        severity=Severity.MEDIUM,
        cloud="azure",
        resource_types=["azurerm_storage_account"],
        frameworks=refs(ism("ism-1139")),
        remediation="Set enable_https_traffic_only = true.",
    )

    def evaluate(self, ctx) -> List[Finding]:
        findings: List[Finding] = []
        for sa in ctx.by_type("azurerm_storage_account"):
            if sa.attributes.get("enable_https_traffic_only") is True:
                findings.append(self.passed(sa, "HTTPS-only enforced"))
            else:
                findings.append(self.fail(sa, "HTTPS-only traffic is not enforced"))
        return findings

