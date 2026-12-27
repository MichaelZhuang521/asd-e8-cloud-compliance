"""Conservative checks on unevaluated Terraform configuration JSON.

This deliberately small allowlist keeps plan/state rules from interpreting
unresolved source values, defaults or an absent declaration as live evidence.
"""
from __future__ import annotations

from ..models import Resource
from ..rules.common import SENSITIVE_PORTS


def _reference(value, resource, attr="id"):
    return value == "${" + resource.address + "." + attr + "}"


def _synthetic(rule):
    return Resource(cloud=rule.metadata.cloud, type="-", name="(source)",
                    address="(configuration JSON scope)")


def _vpc(rule, ctx, resource):
    matches = [r for r in ctx.by_type("aws_flow_log")
               if _reference(r.attributes.get("vpc_id"), resource)]
    if not matches:
        return rule.skip(resource, "Source only: no explicitly linked VPC flow log; external or unresolved logs not evaluated")
    if any(r.attributes.get("traffic_type") == "ALL" for r in matches):
        return rule.passed(resource, "Source only: an explicitly linked flow log declares ALL traffic")
    if any(r.attributes.get("traffic_type") not in ("ACCEPT", "REJECT") for r in matches):
        return rule.skip(resource, "Source only: flow log traffic type is unknown")
    return rule.fail(resource, "Source only: explicitly linked flow logs do not declare ALL traffic")


def _public_access(rule, ctx, resource):
    matches = [r for r in ctx.by_type("aws_s3_bucket_public_access_block")
               if _reference(r.attributes.get("bucket"), resource)
               or _reference(r.attributes.get("bucket"), resource, "bucket")]
    if len(matches) != 1:
        return rule.skip(resource, "Source only: an unambiguous public access block is not linked")
    flags = [matches[0].attributes.get(k) for k in (
        "block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets")]
    if any(v is False for v in flags):
        return rule.fail(resource, "Source only: a linked public access block explicitly disables a protection")
    if all(v is True for v in flags):
        return rule.passed(resource, "Source only: all four linked public access block flags are true")
    return rule.skip(resource, "Source only: public access block flags are missing or unresolved")


def _standalone_ingress(rule, ctx, resource):
    a = resource.attributes
    if a.get("type") == "egress":
        return rule.skip(resource, "Source only: egress is outside this ingress rule")
    if a.get("type") != "ingress":
        return rule.skip(resource, "Source only: rule direction is unknown")
    cidrs = []
    for key in ("cidr_blocks", "ipv6_cidr_blocks"):
        values = a.get(key, [])
        if not isinstance(values, list) or any(not isinstance(v, str) for v in values):
            return rule.skip(resource, "Source only: CIDR list is unresolved")
        cidrs.extend(values)
    from ipaddress import ip_network
    try:
        networks = [ip_network(c, strict=True) for c in cidrs]
    except ValueError:
        return rule.skip(resource, "Source only: CIDR is not a literal canonical network")
    if any("/" not in value for value in cidrs):
        return rule.skip(resource, "Source only: CIDR prefix length is missing")
    if not networks:
        return rule.skip(resource, "Source only: no literal CIDR sources; security group or prefix-list references not evaluated")
    protocol = a.get("protocol")
    if type(protocol) not in (str, int) or protocol not in ("-1", -1, "tcp", "udp", "6", "17", 6, 17):
        return rule.skip(resource, "Source only: protocol is not an explicit supported protocol")
    if not any(n.prefixlen == 0 for n in networks):
        return rule.passed(resource, "Source only: declared CIDRs do not include an internet-wide prefix")
    if protocol in ("-1", -1):
        return rule.fail(resource, "Source only: all protocols allowed from internet-wide CIDR")
    low, high = a.get("from_port"), a.get("to_port")
    if type(low) is not int or type(high) is not int or not 0 <= low <= high <= 65535:
        return rule.skip(resource, "Source only: port range is missing, invalid or unresolved")
    if any(low <= p <= high for p in SENSITIVE_PORTS):
        return rule.fail(resource, "Source only: internet-wide CIDR permits a sensitive port")
    return rule.passed(resource, "Source only: literal ingress range does not include a listed sensitive port")


_HANDLERS = {"aws-vpc-001": _vpc, "aws-s3-002": _public_access,
             "aws-sg-003": _standalone_ingress}


def evaluate_config_rule(rule, ctx):
    handler = _HANDLERS.get(rule.metadata.rule_id)
    if handler is None:
        return [rule.skip(_synthetic(rule), "Not evaluated for unevaluated configuration JSON; use plan/state")]
    resources = [r for kind in rule.metadata.resource_types for r in ctx.by_type(kind)]
    if not resources:
        return [rule.skip(_synthetic(rule), "No applicable declaration in configuration JSON; not an account-level assertion")]
    return [handler(rule, ctx, r) for r in resources]
