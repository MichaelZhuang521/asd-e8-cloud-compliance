"""Network security group rules for Azure."""

from __future__ import annotations

from typing import List

from ...engine.base import Rule
from ...framework import ism, refs
from ...models import Finding, RuleMetadata, Severity
from ..common import as_list, expand_port_spec, intersects_sensitive, is_open_cidr, ref_matches


def _sources(rule: dict) -> List[str]:
    out = []
    if rule.get("source_address_prefix"):
        out.append(rule["source_address_prefix"])
    out.extend(as_list(rule.get("source_address_prefixes")))
    return out


def _destinations(rule: dict) -> List[str]:
    out = []
    if rule.get("destination_address_prefix"):
        out.append(rule["destination_address_prefix"])
    out.extend(as_list(rule.get("destination_address_prefixes")))
    return out


def _source_open(rule: dict) -> bool:
    return any(is_open_cidr(s) for s in _sources(rule))


def _specific_sensitive_port(rule: dict) -> bool:
    dst = rule.get("destination_port_range")
    dsts = [dst] if dst else as_list(rule.get("destination_port_ranges"))
    if any(str(d) == "*" for d in dsts):
        return False  # handled by the allow-all rule
    ports = set()
    for d in dsts:
        ports |= expand_port_spec(str(d))
    return intersects_sensitive(ports)


def _is_allow_all_inbound(rule: dict) -> bool:
    if rule.get("direction") != "Inbound" or rule.get("access") != "Allow":
        return False
    if not _source_open(rule):
        return False
    if rule.get("destination_port_range") != "*":
        return False
    return any(is_open_cidr(d) for d in _destinations(rule))


class AzureNsgSensitivePortsRule(Rule):
    metadata = RuleMetadata(
        rule_id="azure-nsg-001",
        title="NSGs do not expose sensitive ports to the internet",
        description="Detects inbound Allow rules from the internet to management or database ports.",
        severity=Severity.HIGH,
        cloud="azure",
        resource_types=["azurerm_network_security_group"],
        frameworks=refs(ism("ism-1182"), ism("ism-0520")),
        remediation="Restrict inbound sources to specific address prefixes; never expose SSH/RDP/database ports to the internet.",
    )

    def evaluate(self, ctx) -> List[Finding]:
        findings: List[Finding] = []
        for nsg in ctx.by_type("azurerm_network_security_group"):
            if not nsg.attributes.get("security_rule"):
                findings.append(self.skip(nsg, "No inline security rule evidence; no group-level assertion"))
                continue
            bad = [
                r
                for r in as_list(nsg.attributes.get("security_rule"))
                if r.get("direction") == "Inbound"
                and r.get("access") == "Allow"
                and _source_open(r)
                and _specific_sensitive_port(r)
            ]
            if bad:
                findings.append(self.fail(nsg, f"{len(bad)} rule(s) expose sensitive ports to the internet", security_rule=bad))
            else:
                findings.append(self.passed(nsg, "No internet-exposed sensitive ports in inline rules"))
        return findings


class AzureNsgAllowAllRule(Rule):
    metadata = RuleMetadata(
        rule_id="azure-nsg-002",
        title="NSGs do not allow all inbound traffic from the internet",
        description="Detects inbound Allow rules that open every port from any source.",
        severity=Severity.HIGH,
        cloud="azure",
        resource_types=["azurerm_network_security_group"],
        frameworks=refs(ism("ism-1182")),
        remediation="Remove any rule that allows '*' on '*' from the internet; use default-deny with least-privilege allows.",
    )

    def evaluate(self, ctx) -> List[Finding]:
        findings: List[Finding] = []
        for nsg in ctx.by_type("azurerm_network_security_group"):
            if not nsg.attributes.get("security_rule"):
                findings.append(self.skip(nsg, "No inline security rule evidence; no group-level assertion"))
                continue
            bad = [r for r in as_list(nsg.attributes.get("security_rule")) if _is_allow_all_inbound(r)]
            if bad:
                findings.append(self.fail(nsg, "Allow-all inbound rule from the internet", security_rule=bad))
            else:
                findings.append(self.passed(nsg, "No allow-all inbound rule in inline rules"))
        return findings


class AzureSubnetNsgRule(Rule):
    metadata = RuleMetadata(
        rule_id="azure-nsg-003",
        title="Every subnet is associated with a network security group",
        description="Subnets must be protected by an NSG for network segmentation (ISM-1181).",
        severity=Severity.MEDIUM,
        cloud="azure",
        resource_types=["azurerm_subnet"],
        frameworks=refs(ism("ism-1181")),
        remediation="Associate an NSG with every subnet via azurerm_subnet_network_security_group_association.",
    )

    def evaluate(self, ctx) -> List[Finding]:
        findings: List[Finding] = []
        subnets = ctx.by_type("azurerm_subnet")
        assocs = ctx.by_type("azurerm_subnet_network_security_group_association")
        for subnet in subnets:
            matched = [a for a in assocs if ref_matches(a.attributes.get("subnet_id"), subnet, ("id",))]
            if matched:
                findings.append(self.passed(subnet, "NSG associated"))
            else:
                findings.append(self.fail(subnet, "Subnet has no NSG association"))
        return findings


class AzureNsgFlowLogsRule(Rule):
    metadata = RuleMetadata(
        rule_id="azure-nsg-004",
        title="NSG flow logs are enabled",
        description="NSG flow logs capture network traffic metadata, supporting ISM centralised event logging.",
        severity=Severity.MEDIUM,
        cloud="azure",
        resource_types=["azurerm_network_security_group"],
        frameworks=refs(ism("ism-1405")),
        remediation="Attach an azurerm_network_watcher_flow_log with enabled = true to each NSG.",
    )

    def evaluate(self, ctx) -> List[Finding]:
        findings: List[Finding] = []
        nsgs = ctx.by_type("azurerm_network_security_group")
        flows = ctx.by_type("azurerm_network_watcher_flow_log")
        for nsg in nsgs:
            matched = [
                f
                for f in flows
                if ref_matches(f.attributes.get("network_security_group_id"), nsg, ("id",))
                and f.attributes.get("enabled") is not False
            ]
            if matched:
                findings.append(self.passed(nsg, "Flow logs enabled"))
            else:
                findings.append(self.fail(nsg, "No enabled flow log for this NSG"))
        return findings

