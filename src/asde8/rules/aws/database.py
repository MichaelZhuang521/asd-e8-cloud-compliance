"""Database rules for AWS."""

from __future__ import annotations

from typing import List

from ...engine.base import Rule
from ...framework import ism, refs
from ...models import Finding, RuleMetadata, Severity


class AwsRdsEncryptionRule(Rule):
    metadata = RuleMetadata(
        rule_id="aws-rds-001",
        title="RDS instances are encrypted at rest",
        description="Requires storage_encrypted = true on RDS database instances.",
        severity=Severity.HIGH,
        cloud="aws",
        resource_types=["aws_db_instance"],
        frameworks=refs(ism("ism-1080")),
        remediation="Set storage_encrypted = true on aws_db_instance.",
    )

    def evaluate(self, ctx) -> List[Finding]:
        findings: List[Finding] = []
        for db in ctx.by_type("aws_db_instance"):
            if db.attributes.get("storage_encrypted") is True:
                findings.append(self.passed(db, "Encrypted at rest"))
            else:
                findings.append(self.fail(db, "RDS instance is not encrypted at rest"))
        return findings


class AwsRdsPublicRule(Rule):
    metadata = RuleMetadata(
        rule_id="aws-rds-002",
        title="RDS instances are not publicly accessible",
        description="Requires publicly_accessible = false on RDS database instances.",
        severity=Severity.HIGH,
        cloud="aws",
        resource_types=["aws_db_instance"],
        frameworks=refs(ism("ism-1182")),
        remediation="Set publicly_accessible = false and restrict network access via security groups.",
    )

    def evaluate(self, ctx) -> List[Finding]:
        findings: List[Finding] = []
        for db in ctx.by_type("aws_db_instance"):
            if db.attributes.get("publicly_accessible") is True:
                findings.append(self.fail(db, "RDS instance is publicly accessible"))
            else:
                findings.append(self.passed(db, "Not publicly accessible"))
        return findings

