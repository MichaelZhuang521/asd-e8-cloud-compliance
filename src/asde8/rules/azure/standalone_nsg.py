"""Conservative, offline review of standalone Azure NSG rule declarations."""
from __future__ import annotations

import re
from ipaddress import ip_network
from typing import List

from ...engine.base import Rule
from ...framework import ism, refs
from ...models import Finding, RuleMetadata, Severity
from ..common import SENSITIVE_PORTS


_PORT = re.compile(r"([0-9]{1,5})(?:-([0-9]{1,5}))?")


def _one_or_many(attrs, single, plural):
    """Provider exposes mutually exclusive scalar and list fields."""
    value, values = attrs.get(single), attrs.get(plural)
    # Evaluated AzureRM values can encode unused fields as null/empty.
    if value not in (None, ""):
        return [value] if values in (None, []) else None
    if isinstance(values, list) and values:
        return values
    return None


def _address_prefixes(attrs, side):
    if attrs.get(f"{side}_application_security_group_ids") not in (None, []):
        return None
    single, plural = f"{side}_address_prefix", f"{side}_address_prefixes"
    values = _one_or_many(attrs, single, plural)
    if values is None:
        return None
    prefixes = []
    for value in values:
        if not isinstance(value, str):
            return None
        if value.lower() in ("*", "internet"):
            # AzureRM only accepts service tags in the singular field.
            if attrs.get(single) != value:
                return None
            prefixes.append(value)
            continue
        try:
            prefixes.append(str(ip_network(value, strict=True)))
        except ValueError:
            # No dynamic service-tag or ASG membership lookup.
            return None
    return prefixes


def _port_ranges(attrs, side):
    values = _one_or_many(attrs, f"{side}_port_range", f"{side}_port_ranges")
    if values is None:
        return None
    ranges = []
    for value in values:
        if value == "*":
            ranges.append((0, 65535))
            continue
        if not isinstance(value, str):
            return None
        match = _PORT.fullmatch(value)
        if not match:
            return None
        low = int(match[1])
        high = int(match[2] or match[1])
        if not 0 <= low <= high <= 65535:
            return None
        ranges.append((low, high))
    return ranges


def review_standalone_nsg_ingress(rule, resource):
    """Evaluate only a literal, standalone inbound Allow declaration.

    No claim is made about effective NSG rules, priority, attachment or routing.
    """
    attrs = resource.attributes
    scope = ("Source only: " if resource.source_format == "terraform_config_json"
             else "Declaration only: ")

    def skip(reason):
        return rule.skip(resource, scope + reason)

    if attrs.get("direction") != "Inbound" or attrs.get("access") != "Allow":
        return skip("not an explicit inbound Allow rule")
    protocol = attrs.get("protocol")
    if protocol not in ("Tcp", "Udp", "*"):
        return skip("protocol is not a supported explicit TCP/UDP/all value")
    sources = _address_prefixes(attrs, "source")
    destinations = _address_prefixes(attrs, "destination")
    source_ports = _port_ranges(attrs, "source")
    destination_ports = _port_ranges(attrs, "destination")
    if any(v is None for v in (sources, destinations, source_ports, destination_ports)):
        return skip("address/port fields are unresolved, invalid or unsupported")
    open_sources = [s for s in sources if s.lower() in ("*", "internet", "0.0.0.0/0", "::/0")]
    ports = sorted(p for p in SENSITIVE_PORTS
                   if any(low <= p <= high for low, high in destination_ports))
    if open_sources and ports:
        return rule.fail(resource, scope + "internet-wide source permits listed sensitive destination ports",
                         sources=open_sources, protocol=protocol, sensitive_ports=ports)
    return rule.passed(resource, scope + "literal rule does not match the internet-wide sensitive-port pattern")


class AzureStandaloneNsgIngressRule(Rule):
    metadata = RuleMetadata(
        rule_id="azure-nsg-005",
        title="Standalone NSG rules do not permit sensitive ports from internet-wide sources",
        description="Offline declaration review of AzureRM standalone inbound Allow rules, including wildcard ports.",
        severity=Severity.HIGH,
        cloud="azure",
        resource_types=["azurerm_network_security_rule"],
        frameworks=refs(ism("ism-1182")),
        engines=["static"],
        remediation="Restrict management/database ports to approved source ranges or private access paths; review effective NSG policies and rule priority.",
    )

    def evaluate(self, ctx) -> List[Finding]:
        return [review_standalone_nsg_ingress(self, resource)
                for resource in ctx.by_type("azurerm_network_security_rule")]


def _covers_all_ports(ranges):
    """Check one declaration's union without expanding 65,536 ports."""
    end = -1
    for low, high in sorted(ranges):
        if low > end + 1:
            return False
        end = max(end, high)
    return end == 65535


def review_standalone_nsg_egress(rule, resource):
    """Identify explicit all-protocol/all-port egress, not effective policy."""
    attrs = resource.attributes
    scope = ("Source only: " if resource.source_format == "terraform_config_json"
             else "Declaration only: ")

    if attrs.get("direction") != "Outbound" or attrs.get("access") != "Allow":
        return rule.skip(resource, scope + "not an explicit outbound Allow rule")
    protocol = attrs.get("protocol")
    if protocol not in ("Tcp", "Udp", "*"):
        return rule.skip(resource, scope + "protocol is not a supported explicit TCP/UDP/all value")
    sources = _address_prefixes(attrs, "source")
    destinations = _address_prefixes(attrs, "destination")
    source_ports = _port_ranges(attrs, "source")
    destination_ports = _port_ranges(attrs, "destination")
    if any(v is None for v in (sources, destinations, source_ports, destination_ports)):
        return rule.skip(resource, scope + "address/port fields are unresolved, invalid or unsupported")
    internet = [d for d in destinations if d.lower() in ("*", "internet", "0.0.0.0/0", "::/0")]
    if (internet and protocol == "*"
            and _covers_all_ports(source_ports) and _covers_all_ports(destination_ports)):
        return rule.fail(resource, scope + "internet-wide destination permits all protocols and ports",
                         destinations=internet, protocol=protocol,
                         source_port_ranges=source_ports, destination_port_ranges=destination_ports)
    return rule.passed(resource, scope + "literal rule does not match the unrestricted egress pattern")


class AzureStandaloneNsgEgressRule(Rule):
    metadata = RuleMetadata(
        rule_id="azure-nsg-006",
        title="Standalone NSG rules do not allow unrestricted internet-wide egress",
        description="Offline review of explicit all-protocol, all-port outbound Allow declarations.",
        severity=Severity.MEDIUM,
        cloud="azure",
        resource_types=["azurerm_network_security_rule"],
        frameworks=refs(ism("ism-1182")),
        engines=["static"],
        remediation="Limit custom outbound permissions to approved destinations and ports; review effective rules, default outbound permissions and firewall controls.",
    )

    def evaluate(self, ctx) -> List[Finding]:
        return [review_standalone_nsg_egress(self, resource)
                for resource in ctx.by_type("azurerm_network_security_rule")]
