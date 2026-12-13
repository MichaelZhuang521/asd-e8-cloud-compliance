"""S3 storage rules for AWS."""

from __future__ import annotations

from typing import List

from ...engine.base import Rule
from ...framework import e8, ism, refs
from ...models import Finding, RuleMetadata, Severity
from ..common import as_list, ref_matches


class AwsS3EncryptionRule(Rule):
    metadata = RuleMetadata(
        rule_id="aws-s3-001",
        title="S3 buckets are encrypted at rest",
        description="Requires a server-side encryption configuration (SSE-S3 or SSE-KMS) on every bucket.",
        severity=Severity.HIGH,
        cloud="aws",
        resource_types=["aws_s3_bucket"],
        frameworks=refs(ism("ism-1080")),
        remediation="Set server_side_encryption_configuration with sse_algorithm = \"aws:kms\" or \"AES256\".",
    )

    def evaluate(self, ctx) -> List[Finding]:
        findings: List[Finding] = []
        for bucket in ctx.by_type("aws_s3_bucket"):
            algos = []
            for cfg in as_list(bucket.attributes.get("server_side_encryption_configuration")):
                rule = cfg.get("rule") or {}
                default = rule.get("apply_server_side_encryption_by_default") or {}
                alg = default.get("sse_algorithm")
                if alg:
                    algos.append(alg)
            if algos:
                findings.append(self.passed(bucket, f"Encrypted with {', '.join(algos)}"))
            else:
                findings.append(self.fail(bucket, "No server-side encryption configured"))
        return findings


class AwsS3PublicAccessBlockRule(Rule):
    metadata = RuleMetadata(
        rule_id="aws-s3-002",
        title="S3 buckets have public access blocked",
        description="Requires an aws_s3_bucket_public_access_block with all four block flags enabled.",
        severity=Severity.CRITICAL,
        cloud="aws",
        resource_types=["aws_s3_bucket"],
        frameworks=refs(ism("ism-0520")),
        remediation="Attach aws_s3_bucket_public_access_block with block_public_acls, block_public_policy, ignore_public_acls and restrict_public_buckets all true.",
    )

    _FLAGS = ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets")

    def evaluate(self, ctx) -> List[Finding]:
        findings: List[Finding] = []
        buckets = ctx.by_type("aws_s3_bucket")
        pabs = ctx.by_type("aws_s3_bucket_public_access_block")
        for bucket in buckets:
            matched = [p for p in pabs if ref_matches(p.attributes.get("bucket"), bucket, ("id", "bucket"))]
            if not matched:
                findings.append(self.fail(bucket, "No aws_s3_bucket_public_access_block attached"))
                continue
            flags = {k: matched[0].attributes.get(k) is True for k in self._FLAGS}
            if all(flags.values()):
                findings.append(self.passed(bucket, "Public access fully blocked"))
            else:
                findings.append(self.fail(bucket, "Public access block not fully enabled", **flags))
        return findings


class AwsS3VersioningRule(Rule):
    metadata = RuleMetadata(
        rule_id="aws-s3-003",
        title="S3 buckets have versioning enabled",
        description="Versioning protects against accidental or malicious deletion, supporting backup/recovery objectives.",
        severity=Severity.MEDIUM,
        cloud="aws",
        resource_types=["aws_s3_bucket"],
        frameworks=refs(e8(8), ism("ism-0119")),
        remediation="Set versioning { enabled = true } on the bucket.",
    )

    def evaluate(self, ctx) -> List[Finding]:
        findings: List[Finding] = []
        for bucket in ctx.by_type("aws_s3_bucket"):
            versioning = as_list(bucket.attributes.get("versioning"))
            if any(v.get("enabled") is True for v in versioning):
                findings.append(self.passed(bucket, "Versioning enabled"))
            else:
                findings.append(self.fail(bucket, "Versioning is not enabled"))
        return findings

