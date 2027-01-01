"""Conservative checks on unevaluated Terraform configuration JSON.

This deliberately small allowlist keeps plan/state rules from interpreting
unresolved source values, defaults or an absent declaration as live evidence.
"""
from __future__ import annotations

from ..models import Resource
from ..rules.azure.subnet_association import review_subnet_nsg_association
from ..rules.aws.security_groups import review_literal_egress, review_literal_ingress
from ..rules.azure.standalone_nsg import review_standalone_nsg_ingress, review_standalone_nsg_egress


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
    return review_literal_ingress(rule, resource)


def _azure_standalone_ingress(rule, ctx, resource):
    return review_standalone_nsg_ingress(rule, resource)


def _azure_standalone_egress(rule, ctx, resource):
    return review_standalone_nsg_egress(rule, resource)


def _standalone_egress(rule, ctx, resource):
    if resource.type == "aws_security_group":
        return rule.skip(resource, "Source only: inline egress and implicit defaults are not evaluated")
    return review_literal_egress(rule, resource)


_HANDLERS = {"aws-vpc-001": _vpc, "aws-s3-002": _public_access,
             "aws-sg-002": _standalone_egress, "aws-sg-003": _standalone_ingress,
             "azure-nsg-003": review_subnet_nsg_association,
             "azure-nsg-005": _azure_standalone_ingress, "azure-nsg-006": _azure_standalone_egress}


def evaluate_config_rule(rule, ctx):
    handler = _HANDLERS.get(rule.metadata.rule_id)
    if handler is None:
        return [rule.skip(_synthetic(rule), "Not evaluated for unevaluated configuration JSON; use plan/state")]
    resources = [r for kind in rule.metadata.resource_types for r in ctx.by_type(kind)]
    if not resources:
        return [rule.skip(_synthetic(rule), "No applicable declaration in configuration JSON; not an account-level assertion")]
    return [handler(rule, ctx, r) for r in resources]
