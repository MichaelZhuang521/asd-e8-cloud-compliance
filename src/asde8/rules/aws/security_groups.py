"""Security group rules for AWS."""

from __future__ import annotations

from ipaddress import ip_network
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


def _review_literal_rule(rule, resource, direction):
    """Review a standalone declaration, never effective network reachability.

    Literal modern and legacy declarations are judged only when CIDRs and
    protocol/ports are explicit. Unknown or unsupported values remain SKIP.
    """
    attrs = resource.attributes
    modern = resource.type == f"aws_vpc_security_group_{direction}_rule"
    endpoint = "source" if direction == "ingress" else "destination"
    prefix = ("Source only: " if resource.source_format == "terraform_config_json"
              else "Declaration only: ")

    def skip(reason):
        return rule.skip(resource, prefix + reason)

    if not modern and (resource.type != "aws_security_group_rule"
                       or attrs.get("type") != direction):
        return skip(f"declaration does not establish {direction} direction")

    if modern:
        source_keys = ("cidr_ipv4", "cidr_ipv6", "prefix_list_id",
                       "referenced_security_group_id")
        sources = [k for k in source_keys if attrs.get(k) is not None]
        if len(sources) != 1 or sources[0] not in ("cidr_ipv4", "cidr_ipv6"):
            return skip(f"exactly one literal IPv4 or IPv6 CIDR {endpoint} is required")
        key = sources[0]
        cidrs = [(attrs[key], 4 if key == "cidr_ipv4" else 6)]
        protocol = attrs.get("ip_protocol")
    else:
        # Prefix-list or referenced-group contents are not evaluated by this
        # source rule, so do not pass a rule with these additional sources.
        if (attrs.get("prefix_list_ids") not in (None, [])
                or attrs.get("source_security_group_id") is not None
                or (attrs.get("self") is not None and attrs.get("self") is not False)):
            return skip(f"security-group or prefix-list {endpoint}s are not evaluated")
        cidrs = []
        for key, version in (("cidr_blocks", 4), ("ipv6_cidr_blocks", 6)):
            values = attrs.get(key, [])
            if not isinstance(values, list):
                return skip("CIDR list is unresolved")
            cidrs.extend((value, version) for value in values)
        protocol = attrs.get("protocol")

    if not cidrs:
        return skip(f"no literal CIDR {endpoint}s")
    networks = []
    for value, version in cidrs:
        if not isinstance(value, str) or "/" not in value:
            return skip("CIDR is missing or not a literal network")
        try:
            network = ip_network(value, strict=True)
        except ValueError:
            return skip("CIDR is not a literal canonical network")
        if network.version != version:
            return skip(f"CIDR does not match its IPv4/IPv6 {endpoint} field")
        networks.append(network)

    if type(protocol) not in (str, int) or protocol not in (
            "-1", -1, "tcp", "udp", "6", "17", 6, 17):
        return skip("protocol is not an explicit supported protocol")

    low, high = attrs.get("from_port"), attrs.get("to_port")
    all_protocols = protocol in ("-1", -1)
    if all_protocols:
        # The modern resource requires these to be omitted for ip_protocol=-1.
        if modern and (low is not None or high is not None):
            return skip("all-protocol modern rules must omit port bounds")
    elif type(low) is not int or type(high) is not int or not 0 <= low <= high <= 65535:
        return skip("port range is missing, invalid or unresolved")

    open_cidrs = [str(n) for n in networks if n.prefixlen == 0]
    if not open_cidrs:
        return rule.passed(resource, prefix + "declared CIDRs do not include an internet-wide prefix")
    if all_protocols:
        relation = "from" if direction == "ingress" else "to"
        return rule.fail(resource, prefix + f"all protocols allowed {relation} internet-wide CIDR",
                         cidrs=open_cidrs, protocol=str(protocol), direction=direction)
    if direction == "egress":
        return rule.passed(resource, prefix + "literal rule does not allow all protocols to an internet-wide CIDR")
    sensitive = sorted(p for p in SENSITIVE_PORTS if low <= p <= high)
    if sensitive:
        return rule.fail(resource, prefix + "internet-wide CIDR permits a sensitive port",
                         cidrs=open_cidrs, protocol=str(protocol), from_port=low,
                         to_port=high, sensitive_ports=sensitive)
    return rule.passed(resource, prefix + "literal ingress range does not include a listed sensitive port")


def review_literal_ingress(rule, resource):
    return _review_literal_rule(rule, resource, "ingress")


def review_literal_egress(rule, resource):
    return _review_literal_rule(rule, resource, "egress")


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
        description="Detects unrestricted all-protocol egress in inline and standalone rules to 0.0.0.0/0 or ::/0.",
        severity=Severity.MEDIUM,
        cloud="aws",
        resource_types=["aws_security_group", "aws_security_group_rule", "aws_vpc_security_group_egress_rule"],
        frameworks=refs(ism("ism-1182")),
        remediation="Restrict egress to required destinations only (ISM-1182: limit traffic flow to what is required).",
    )

    def evaluate(self, ctx) -> List[Finding]:
        findings: List[Finding] = []
        for sg in ctx.by_type("aws_security_group"):
            if sg.attributes.get("egress") is None:
                findings.append(self.skip(sg, "No explicit inline egress evidence; standalone rules reviewed separately"))
                continue
            bad = []
            for rule in as_list(sg.attributes.get("egress")):
                cidrs = as_list(rule.get("cidr_blocks")) + as_list(rule.get("ipv6_cidr_blocks"))
                if protocol_is_all(rule.get("protocol")) and any(is_open_cidr(c) for c in cidrs):
                    bad.append(rule)
            if bad:
                findings.append(self.fail(sg, "Unrestricted egress (all protocols to the internet)", egress=bad))
            else:
                findings.append(self.passed(
                    sg, "No unrestricted inline egress observed; standalone rules reviewed separately"))
        for resource in ctx.by_type("aws_security_group_rule"):
            if resource.attributes.get("type") != "ingress":
                findings.append(review_literal_egress(self, resource))
        for resource in ctx.by_type("aws_vpc_security_group_egress_rule"):
            findings.append(review_literal_egress(self, resource))
        return findings


class AwsSecurityGroupRuleOpenIngressRule(Rule):
    metadata = RuleMetadata(
        rule_id="aws-sg-003",
        title="Standalone security group rules do not expose sensitive ports",
        description="Reviews legacy standalone and modern per-rule ingress resources for sensitive ports exposed to internet-wide CIDRs.",
        severity=Severity.HIGH,
        cloud="aws",
        resource_types=["aws_security_group_rule", "aws_vpc_security_group_ingress_rule"],
        frameworks=refs(ism("ism-1182")),
        remediation="Restrict source CIDRs on standalone ingress rules.",
    )

    def evaluate(self, ctx) -> List[Finding]:
        findings: List[Finding] = []
        for rule_res in ctx.by_type("aws_security_group_rule"):
            if rule_res.attributes.get("type") != "ingress":
                findings.append(self.skip(rule_res, "Not an explicit ingress rule"))
                continue
            if _rule_open_to_sensitive(rule_res.attributes):
                findings.append(self.fail(rule_res, "Sensitive port exposed to the internet"))
            else:
                findings.append(self.passed(rule_res))
        for rule_res in ctx.by_type("aws_vpc_security_group_ingress_rule"):
            findings.append(review_literal_ingress(self, rule_res))
        return findings

