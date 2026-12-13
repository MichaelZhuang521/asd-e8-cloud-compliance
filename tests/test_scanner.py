"""End-to-end scans over the example Terraform configurations."""

import unittest
from pathlib import Path

from asde8.engine.scanner import Scanner
from asde8.models import Status
from asde8.providers.static import load_static
from asde8.rules import build_registry


EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def _scan(relpath: str, cloud: str):
    scanner = Scanner(build_registry())
    resources = load_static(str(EXAMPLES / relpath))
    result = scanner.scan(resources, cloud=cloud, engine="static")
    summary = scanner.summarize(result, engine="static", cloud=cloud)
    return result, summary


class ScannerTest(unittest.TestCase):
    def test_aws_compliant_has_no_failures(self):
        _, summary = _scan("aws/compliant", "aws")
        self.assertEqual(summary.failed, 0)
        self.assertGreater(summary.passed, 0)

    def test_aws_non_compliant_has_failures(self):
        result, summary = _scan("aws/non-compliant", "aws")
        self.assertGreater(summary.failed, 0)
        failed_ids = {f.rule_id for f in result.findings if f.status is Status.FAIL}
        for expected in ("aws-sg-001", "aws-s3-002", "aws-iam-001", "aws-rds-001", "aws-cloudtrail-001"):
            self.assertIn(expected, failed_ids)

    def test_azure_compliant_has_no_failures(self):
        _, summary = _scan("azure/compliant", "azure")
        self.assertEqual(summary.failed, 0)
        self.assertGreater(summary.passed, 0)

    def test_azure_non_compliant_has_failures(self):
        result, summary = _scan("azure/non-compliant", "azure")
        self.assertGreater(summary.failed, 0)
        failed_ids = {f.rule_id for f in result.findings if f.status is Status.FAIL}
        for expected in ("azure-nsg-001", "azure-nsg-002", "azure-storage-001", "azure-keyvault-001"):
            self.assertIn(expected, failed_ids)

    def test_live_only_rules_excluded_from_static(self):
        result, _ = _scan("aws/compliant", "aws")
        rule_ids = {f.rule_id for f in result.findings}
        self.assertNotIn("aws-iam-002", rule_ids)
        self.assertNotIn("aws-iam-003", rule_ids)


if __name__ == "__main__":
    unittest.main()

