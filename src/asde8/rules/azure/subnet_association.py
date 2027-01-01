"""Conservative evidence review for an explicitly associated Azure subnet."""
from __future__ import annotations

import re

SUBNET = "azurerm_subnet"
NSG = "azurerm_network_security_group"
ASSOCIATION = "azurerm_subnet_network_security_group_association"
_ARM_PREFIX = r"/subscriptions/[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}/resourceGroups/[^/\s]+/providers/Microsoft\.Network/"
_ARM_SUBNET = re.compile(_ARM_PREFIX + r"virtualNetworks/[^/\s]+/subnets/[^/\s]+", re.I)
_ARM_NSG = re.compile(_ARM_PREFIX + r"networkSecurityGroups/[^/\s]+", re.I)


def _expanded(resource):
    return not any(key in resource.attributes for key in ("count", "for_each"))


def _target_matches(value, resource, pattern):
    if not isinstance(value, str) or not _expanded(resource):
        return False
    # Source references must identify the exact Terraform address and ID.
    ref = resource.address + ".id"
    if value == "${" + ref + "}":
        return True
    if resource.source_format != "terraform_config_json" and value == ref:
        return True
    # Evaluated ARM IDs are case-insensitive; never match on a name suffix.
    declared_id = resource.attributes.get("id")
    return (resource.source_format != "terraform_config_json"
            and isinstance(declared_id, str)
            and pattern.fullmatch(declared_id) is not None
            and pattern.fullmatch(value) is not None
            and value.casefold() == declared_id.casefold())


def review_subnet_nsg_association(rule, ctx, subnet):
    scope = ("Source only: " if subnet.source_format == "terraform_config_json"
             else "Declaration only: ")
    name = subnet.attributes.get("name")
    if (not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+", name)
            or name.startswith(("var.", "local.", "module.", "data.")) or not _expanded(subnet)):
        return rule.skip(subnet, scope + "subnet name or instance scope is unresolved")
    if name.casefold() == "gatewaysubnet":
        return rule.skip(subnet, scope + "GatewaySubnet is a service exception; NSGs are unsupported")
    subnets = ctx.by_type(SUBNET)
    assocs = [a for a in ctx.by_type(ASSOCIATION)
              if _target_matches(a.attributes.get("subnet_id"), subnet, _ARM_SUBNET)]
    if not assocs:
        return rule.skip(subnet, scope + "no exact association in supplied evidence; external state is unknown")
    if len(assocs) != 1 or not _expanded(assocs[0]):
        return rule.skip(subnet, scope + "multiple or unexpanded associations; target is ambiguous")
    association = assocs[0]
    # Reject duplicate subnet definitions/IDs rather than passing on an ambiguous match.
    if sum(_target_matches(association.attributes.get("subnet_id"), s, _ARM_SUBNET)
           for s in subnets) != 1:
        return rule.skip(subnet, scope + "subnet reference is ambiguous")
    groups = [g for g in ctx.by_type(NSG)
              if _target_matches(association.attributes.get("network_security_group_id"), g, _ARM_NSG)]
    if len(groups) != 1:
        return rule.skip(subnet, scope + "NSG target is unresolved, external or ambiguous")
    # Every PASS is only evidence of a declared association to a known NSG.
    return rule.passed(subnet, scope + "exact association links subnet to declared NSG "
                       + groups[0].address + " via " + association.address)
