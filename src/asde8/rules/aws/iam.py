"""Identity and access management rules for AWS."""

from __future__ import annotations

import json
from typing import List

from ...engine.base import Rule
from ...framework import e8, ism, refs
from ...models import Finding, RuleMetadata, Severity
from ..common import as_list


_POLICY_RESOURCE_TYPES = (
    "aws_iam_policy",
    "aws_iam_role_policy",
    "aws_iam_user_policy",
    "aws_iam_group_policy",
)


def _is_all(items) -> bool:
    return any(str(i).strip() in ("*", "*:*") for i in items)


def _wildcard_admin_statements(doc: dict) -> List[dict]:
    bad: List[dict] = []
    for statement in as_list(doc.get("Statement")):
        if not isinstance(statement, dict):
            continue
        if statement.get("Effect") != "Allow":
            continue
        if _is_all(as_list(statement.get("Action"))) and _is_all(as_list(statement.get("Resource"))):
            bad.append(statement)
    return bad


class AwsIamWildcardAdminRule(Rule):
    metadata = RuleMetadata(
        rule_id="aws-iam-001",
        title="IAM policies do not grant full administrative access",
        description="Detects IAM policies that Allow * on * resources, which effectively grants administrator privileges.",
        severity=Severity.CRITICAL,
        cloud="aws",
        resource_types=list(_POLICY_RESOURCE_TYPES),
        frameworks=refs(e8(5)),
        remediation="Scope policies to the specific actions and resources required; follow least privilege.",
    )

    def evaluate(self, ctx) -> List[Finding]:
        findings: List[Finding] = []
        policies = []
        for rtype in _POLICY_RESOURCE_TYPES:
            policies.extend(ctx.by_type(rtype))
        for policy in policies:
            policy_str = policy.attributes.get("policy")
            if not isinstance(policy_str, str):
                findings.append(self.skip(policy, "Policy document is not a plain JSON string (e.g. jsonencode expression)"))
                continue
            try:
                doc = json.loads(policy_str)
            except Exception:
                findings.append(self.skip(policy, "Unable to parse policy JSON"))
                continue
            bad = _wildcard_admin_statements(doc)
            if bad:
                findings.append(self.fail(policy, "Policy grants Allow on * for * resources", statements=bad))
            else:
                findings.append(self.passed(policy))
        return findings


class AwsIamUserMfaRule(Rule):
    metadata = RuleMetadata(
        rule_id="aws-iam-002",
        title="IAM users with console access have MFA enabled",
        description="Every IAM user that can sign in to the console must use multi-factor authentication.",
        severity=Severity.HIGH,
        cloud="aws",
        resource_types=["aws_iam_user"],
        frameworks=refs(e8(7), ism("ism-1401")),
        engines=["live"],
        remediation="Require MFA for all users with a console password (e.g. via an IAM policy or AWS Organizations SCP).",
    )

    def evaluate(self, ctx) -> List[Finding]:
        findings: List[Finding] = []
        for user in ctx.by_type("aws_iam_user"):
            password = bool(user.attributes.get("password_enabled"))
            mfa = bool(user.attributes.get("mfa_active"))
            if not password:
                findings.append(self.skip(user, "User has no console access"))
            elif not mfa:
                findings.append(self.fail(user, "Console user has no MFA device"))
            else:
                findings.append(self.passed(user, "Console user has MFA"))
        return findings


class AwsIamRootRule(Rule):
    metadata = RuleMetadata(
        rule_id="aws-iam-003",
        title="AWS root account is protected with MFA and has no access keys",
        description="The root account must have MFA enabled and no active access keys.",
        severity=Severity.CRITICAL,
        cloud="aws",
        resource_types=["aws_iam_root"],
        frameworks=refs(e8(7), ism("ism-1401")),
        engines=["live"],
        remediation="Enable MFA on the root account and delete any root access keys.",
    )

    def evaluate(self, ctx) -> List[Finding]:
        findings: List[Finding] = []
        for root in ctx.by_type("aws_iam_root"):
            mfa = bool(root.attributes.get("mfa_active"))
            keys = int(root.attributes.get("access_keys_active", 0))
            if not mfa:
                findings.append(self.fail(root, "Root account has no MFA"))
            elif keys:
                findings.append(self.fail(root, f"Root account has {keys} active access key(s)"))
            else:
                findings.append(self.passed(root, "Root account protected with MFA and no access keys"))
        return findings

