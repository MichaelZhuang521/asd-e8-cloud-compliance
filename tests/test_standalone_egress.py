"""Declaration-scoped AWS egress review in source, HCL, plan and state."""
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from asde8.cli import main
from asde8.engine.scanner import Scanner
from asde8.models import Status
from asde8.providers.static import load_static
from asde8.providers.static.terraform_json import load_terraform_json
from asde8.rules import build_registry

MODERN = "aws_vpc_security_group_egress_rule"
LEGACY = "aws_security_group_rule"
ROOT = Path(__file__).resolve().parents[1]
RULE = "aws-sg-002"


def scan_type(kind, attrs, source_kind):
    if source_kind == "source":
        doc = {"resource": {kind: {"test": attrs}}}
    else:
        doc = {source_kind: {"root_module": {"resources": [{
            "address": kind + ".test", "mode": "managed", "type": kind,
            "name": "test", "values": attrs,
        }]}}}
    resources = load_terraform_json(json.dumps(doc))
    result = Scanner(build_registry()).scan(resources, cloud="aws", rule_ids=[RULE])
    return result.findings


class StandaloneEgressTest(unittest.TestCase):
    def test_modern_egress_pass_fail_and_evidence(self):
        cases = [
            (dict(cidr_ipv4="0.0.0.0/0", ip_protocol="-1"), Status.FAIL),
            (dict(cidr_ipv6="::/0", ip_protocol=-1), Status.FAIL),
            (dict(cidr_ipv6="2001:db8::/32", ip_protocol="-1"), Status.PASS),
            (dict(cidr_ipv4="0.0.0.0/0", ip_protocol="tcp", from_port=443,
                  to_port=443), Status.PASS),
            (dict(cidr_ipv4="0.0.0.0/0", ip_protocol=17, from_port=53,
                  to_port=53), Status.PASS),
        ]
        for source_kind in ("source", "planned_values", "values"):
            for attrs, expected in cases:
                with self.subTest(source=source_kind, attrs=attrs):
                    rows = scan_type(MODERN, attrs, source_kind)
                    self.assertEqual(len(rows), 1)
                    row = rows[0]
                    self.assertEqual(row.status, expected)
                    self.assertEqual(row.resource_address, MODERN + ".test")
                    if expected == Status.FAIL:
                        self.assertEqual(row.evidence["direction"], "egress")
                        self.assertEqual(row.evidence["protocol"], "-1")
                        self.assertEqual(row.evidence["cidrs"], [
                            attrs.get("cidr_ipv4", attrs.get("cidr_ipv6"))])
                        self.assertIn("to internet-wide", row.message)

    def test_modern_unresolved_invalid_or_unsupported_is_skip(self):
        cases = [
            dict(cidr_ipv4="${var.cidr}", ip_protocol="-1"),
            dict(cidr_ipv4="0.0.0.0/0", ip_protocol="${var.protocol}"),
            dict(cidr_ipv4="::/0", ip_protocol="-1"),
            dict(cidr_ipv6="::/0", cidr_ipv4="0.0.0.0/0", ip_protocol="-1"),
            dict(cidr_ipv4="198.51.100.1/24", ip_protocol="-1"),
            dict(prefix_list_id="pl-demo", ip_protocol="-1"),
            dict(referenced_security_group_id="sg-demo", ip_protocol="-1"),
            dict(cidr_ipv4="0.0.0.0/0", referenced_security_group_id="sg-demo", ip_protocol="-1"),
            dict(cidr_ipv4="0.0.0.0/0", ip_protocol="-1", from_port=0, to_port=0),
            dict(cidr_ipv4="0.0.0.0/0", ip_protocol="tcp", from_port=True, to_port=443),
            dict(cidr_ipv4="0.0.0.0/0", ip_protocol="tcp", from_port=443, to_port=22),
            dict(cidr_ipv4="0.0.0.0/0", ip_protocol="tcp", from_port=22, to_port=65536),
            dict(cidr_ipv4="0.0.0.0/0", ip_protocol="icmp"),
            dict(ip_protocol="-1"),
        ]
        for source_kind in ("source", "planned_values", "values"):
            for attrs in cases:
                with self.subTest(source=source_kind, attrs=attrs):
                    self.assertEqual(scan_type(MODERN, attrs, source_kind)[0].status, Status.SKIP)

    def test_legacy_explicit_egress_and_direction(self):
        baseline = {"type": "egress", "protocol": "-1", "from_port": 0,
                    "to_port": 0, "ipv6_cidr_blocks": ["::/0"]}
        for source_kind in ("source", "planned_values", "values"):
            for overrides, expected in (
                ({}, Status.FAIL),
                ({"ipv6_cidr_blocks": ["2001:db8::/32"]}, Status.PASS),
                ({"type": "${var.direction}"}, Status.SKIP),
                ({"prefix_list_ids": ["pl-demo"]}, Status.SKIP),
            ):
                with self.subTest(source=source_kind, overrides=overrides):
                    rows = scan_type(LEGACY, {**baseline, **overrides}, source_kind)
                    self.assertEqual(rows[0].status, expected)
            ingress = scan_type(LEGACY, {**baseline, "type": "ingress"}, source_kind)
            self.assertFalse(any(row.status in (Status.PASS, Status.FAIL) for row in ingress))

    def test_group_without_explicit_egress_is_not_pass(self):
        for source_kind in ("source", "planned_values", "values"):
            self.assertEqual(scan_type("aws_security_group", {}, source_kind)[0].status,
                             Status.SKIP)
        # Source-only review deliberately does not evaluate inline rules.
        row = scan_type("aws_security_group", {
            "egress": [{"protocol": "-1", "cidr_blocks": ["0.0.0.0/0"]}]
        }, "source")[0]
        self.assertEqual(row.status, Status.SKIP)

    def test_hcl_egress_and_legacy_ingress_is_not_pass(self):
        hcl = '''
resource "aws_vpc_security_group_egress_rule" "test" {
  security_group_id = aws_security_group.demo.id
  cidr_ipv4 = "0.0.0.0/0"
  ip_protocol = "-1"
}
resource "aws_security_group_rule" "older" {
  type = "egress"
  protocol = "-1"
  from_port = 0
  to_port = 0
  ipv6_cidr_blocks = ["::/0"]
}
'''
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "test.tf"
            path.write_text(hcl)
            resources = load_static(str(path))
        scanner = Scanner(build_registry())
        findings = scanner.scan(resources, cloud="aws", rule_ids=[RULE]).findings
        self.assertEqual([f.status for f in findings], [Status.FAIL, Status.FAIL])
        ingress = scanner.scan(resources, cloud="aws", rule_ids=["aws-sg-003"]).findings
        self.assertEqual([f.status for f in ingress], [Status.SKIP])

    def test_cli_fixture_medium_gate_and_no_conclusive_source(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = main(["scan", "--cloud", "aws", "--rule", RULE, "--input",
                       str(ROOT / "examples/aws/modern-egress"), "--format",
                       "json", "--fail-on", "medium"])
        self.assertEqual(rc, 1)
        report = json.loads(out.getvalue())
        summary = report["summary"]
        self.assertEqual(summary["input_format"], "terraform_config_json")
        self.assertEqual(summary["resources_seen"], 7)
        self.assertEqual((summary["failed"], summary["passed"],
                          summary["skipped"], summary["errored"]), (2, 2, 2, 0))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "unknown.tf.json"
            path.write_text(json.dumps({"resource": {MODERN: {"unknown": {
                "cidr_ipv4": "${var.destination}", "ip_protocol": "-1"}}}}))
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                rc = main(["scan", "--cloud", "aws", "--rule", RULE, "--input",
                           str(path), "--fail-on", "medium"])
        self.assertEqual(rc, 2)
