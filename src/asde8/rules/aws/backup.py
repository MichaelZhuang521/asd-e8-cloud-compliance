"""Backup rules for AWS."""

from __future__ import annotations

from typing import List

from ...engine.base import Rule
from ...framework import e8, ism, refs
from ...models import Finding, RuleMetadata, Severity
from ..common import synthetic_resource


class AwsBackupPlanRule(Rule):
    metadata = RuleMetadata(
        rule_id="aws-backup-001",
        title="AWS Backup plans are defined",
        description="Requires at least one aws_backup_plan, supporting Essential Eight 'regular backups'.",
        severity=Severity.MEDIUM,
        cloud="aws",
        resource_types=["aws_backup_plan"],
        frameworks=refs(e8(8), ism("ism-0119")),
        remediation="Define an aws_backup_plan with appropriate retention and test restoration regularly.",
    )

    def evaluate(self, ctx) -> List[Finding]:
        plans = ctx.by_type("aws_backup_plan")
        if not plans:
            return [self.fail(synthetic_resource("aws", "aws_backup_plan"), "No AWS Backup plan found")]
        return [self.passed(p, "Backup plan defined") for p in plans]

