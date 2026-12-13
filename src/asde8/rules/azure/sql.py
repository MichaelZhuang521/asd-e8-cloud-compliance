"""SQL server rules for Azure."""

from __future__ import annotations

from typing import List

from ...engine.base import Rule
from ...framework import ism, refs
from ...models import Finding, RuleMetadata, Severity


def _tls_version(resource) -> str | None:
    return resource.attributes.get("minimal_tls_version") or resource.attributes.get("minimum_tls_version")


class AzureSqlTlsRule(Rule):
    metadata = RuleMetadata(
        rule_id="azure-sql-001",
        title="SQL servers require TLS 1.2 or higher",
        description="Requires minimal_tls_version of 1.2 or 1.3 on SQL servers.",
        severity=Severity.HIGH,
        cloud="azure",
        resource_types=["azurerm_mssql_server", "azurerm_sql_server"],
        frameworks=refs(ism("ism-1139")),
        remediation="Set minimal_tls_version = \"1.2\" (or 1.3).",
    )

    def evaluate(self, ctx) -> List[Finding]:
        findings: List[Finding] = []
        servers = ctx.by_type("azurerm_mssql_server") + ctx.by_type("azurerm_sql_server")
        for srv in servers:
            tls = _tls_version(srv)
            if tls in ("1.2", "1.3"):
                findings.append(self.passed(srv, f"TLS {tls}"))
            else:
                findings.append(self.fail(srv, f"TLS version is {tls or 'not set'} (requires 1.2 or higher)"))
        return findings


class AzureSqlPublicRule(Rule):
    metadata = RuleMetadata(
        rule_id="azure-sql-002",
        title="SQL servers disable public network access",
        description="Requires public_network_access_enabled = false.",
        severity=Severity.HIGH,
        cloud="azure",
        resource_types=["azurerm_mssql_server"],
        frameworks=refs(ism("ism-1182")),
        remediation="Set public_network_access_enabled = false and use private endpoints.",
    )

    def evaluate(self, ctx) -> List[Finding]:
        findings: List[Finding] = []
        for srv in ctx.by_type("azurerm_mssql_server"):
            if srv.attributes.get("public_network_access_enabled") is False:
                findings.append(self.passed(srv, "Public network access disabled"))
            else:
                findings.append(self.fail(srv, "Public network access is enabled"))
        return findings

