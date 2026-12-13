"""Tests for report renderers."""

import json
import unittest

from asde8.models import Finding, FrameworkRef, ScanSummary, Severity, Status
from asde8.reporting import render


def _sample_finding():
    return Finding(
        rule_id="aws-sg-001",
        title="Security groups do not expose sensitive ports to the internet",
        severity=Severity.HIGH,
        status=Status.FAIL,
        cloud="aws",
        resource_type="aws_security_group",
        resource_address="aws_security_group.bad",
        message="2 ingress rule(s) expose sensitive ports",
        frameworks=[FrameworkRef("ism", "ism-1182", "Network access controls")],
        remediation="Restrict sources.",
    )


class ReportingTest(unittest.TestCase):
    def test_json_report(self):
        summary = ScanSummary(engine="static", cloud="aws", total=1, failed=1)
        text = render(summary, [_sample_finding()], "json")
        doc = json.loads(text)
        self.assertEqual(doc["summary"]["failed"], 1)
        self.assertEqual(doc["findings"][0]["rule_id"], "aws-sg-001")

    def test_sarif_report(self):
        summary = ScanSummary(engine="static", cloud="aws", total=1, failed=1)
        text = render(summary, [_sample_finding()], "sarif")
        doc = json.loads(text)
        self.assertEqual(doc["version"], "2.1.0")
        self.assertEqual(doc["runs"][0]["results"][0]["ruleId"], "aws-sg-001")

    def test_markdown_report(self):
        summary = ScanSummary(engine="static", cloud="aws", total=1, failed=1)
        text = render(summary, [_sample_finding()], "markdown")
        self.assertIn("aws-sg-001", text)


if __name__ == "__main__":
    unittest.main()

