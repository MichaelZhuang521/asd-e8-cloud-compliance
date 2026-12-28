"""Modern AWS ingress declarations across source JSON, HCL and evaluated plan/state."""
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

TYPE = "aws_vpc_security_group_ingress_rule"
ROOT = Path(__file__).resolve().parents[1]
RULE = "aws-sg-003"


def modern(**attributes):
    return {"security_group_id": "sg-example", **attributes}


def scan_modern(attributes, *, source):
    values = modern(**attributes)
    if source:
        doc = {"resource": {TYPE: {"test": values}}}
    else:
        doc = {"planned_values": {"root_module": {"resources": [{
            "address": TYPE + ".test", "mode": "managed", "type": TYPE,
            "name": "test", "values": values,
        }]}}}
    resources = load_terraform_json(json.dumps(doc))
    result = Scanner(build_registry()).scan(resources, cloud="aws", rule_ids=[RULE])
    return result.findings[0]


class ModernIngressTest(unittest.TestCase):
    def test_literal_modern_ingress(self):
        cases = [
            (dict(cidr_ipv4="0.0.0.0/0", ip_protocol="tcp", from_port=22, to_port=22), Status.FAIL),
            (dict(cidr_ipv6="::/0", ip_protocol=17, from_port=3388, to_port=3390), Status.FAIL),
            (dict(cidr_ipv6="::/0", ip_protocol="-1"), Status.FAIL),
            (dict(cidr_ipv4="0.0.0.0/0", ip_protocol="6", from_port=0, to_port=23), Status.FAIL),
            (dict(cidr_ipv4="0.0.0.0/0", ip_protocol="tcp", from_port=443, to_port=443), Status.PASS),
            (dict(cidr_ipv4="198.51.100.0/24", ip_protocol="tcp", from_port=22, to_port=22), Status.PASS),
        ]
        for is_source in (True, False):
            for attributes, expected in cases:
                with self.subTest(source=is_source, attributes=attributes):
                    finding = scan_modern(attributes, source=is_source)
                    self.assertEqual(finding.status, expected)
                    self.assertEqual(finding.resource_address, TYPE + ".test")
                    self.assertTrue(finding.message.startswith("Source only:" if is_source else "Declaration only:"))
                    if finding.status is Status.FAIL:
                        self.assertTrue(finding.evidence["cidrs"])

    def test_invalid_or_unknown_modern_ingress_skips(self):
        baseline = dict(cidr_ipv4="198.51.100.0/24", ip_protocol="tcp",
                        from_port=22, to_port=22)
        cases = [
            dict(cidr_ipv4="${var.cidr}"), dict(cidr_ipv4="198.51.100.1/24"),
            dict(cidr_ipv4="::/0"), dict(cidr_ipv4="198.51.100.1"),
            dict(cidr_ipv6="::/0"), dict(referenced_security_group_id="sg-source"),
            dict(cidr_ipv4=None, prefix_list_id="pl-source"),
            dict(cidr_ipv4=None), dict(ip_protocol="icmp"),
            dict(ip_protocol="${var.proto}"), dict(from_port="${var.port}"),
            dict(from_port=True), dict(from_port=-1), dict(to_port=65536),
            dict(from_port=443, to_port=22), dict(ip_protocol="-1"),
        ]
        for is_source in (True, False):
            for override in cases:
                with self.subTest(source=is_source, override=override):
                    finding = scan_modern({**baseline, **override}, source=is_source)
                    self.assertEqual(finding.status, Status.SKIP)

    def test_legacy_source_cannot_pass_malformed_or_unresolved_private_ingress(self):
        baseline = dict(type="ingress", cidr_blocks=["198.51.100.0/24"],
                        protocol="tcp", from_port=22, to_port=22)
        for override in (
            dict(from_port="${var.port}"), dict(to_port=70000),
            dict(cidr_blocks=["::/0"]), dict(prefix_list_ids=["pl-source"]),
            dict(self=True), dict(source_security_group_id="${var.sg}"),
        ):
            with self.subTest(override=override):
                doc = {"resource": {"aws_security_group_rule": {
                    "legacy": {**baseline, **override}
                }}}
                resources = load_terraform_json(json.dumps(doc))
                finding = Scanner(build_registry()).scan(resources, cloud="aws", rule_ids=[RULE]).findings[0]
                self.assertEqual(finding.status, Status.SKIP)

    def test_hcl_and_state_modern_ingress(self):
        hcl = '''
resource "aws_vpc_security_group_ingress_rule" "test" {
  security_group_id = aws_security_group.demo.id
  cidr_ipv6 = "::/0"
  ip_protocol = "tcp"
  from_port = 22
  to_port = 22
}
'''
        state = {"values": {"root_module": {"resources": [{
            "address": TYPE + ".test", "mode": "managed", "type": TYPE,
            "name": "test", "values": modern(cidr_ipv6="::/0",
                                             ip_protocol="tcp", from_port=22, to_port=22),
        }]}}}
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder) / "modern.tf"
            p.write_text(hcl)
            declarations = load_static(str(p))
        scanner = Scanner(build_registry())
        for resources in (declarations, load_terraform_json(json.dumps(state))):
            result = scanner.scan(resources, cloud="aws", rule_ids=[RULE])
            self.assertEqual(result.findings[0].status, Status.FAIL)
            self.assertEqual(result.findings[0].evidence["sensitive_ports"], [22])

    def test_cli_synthetic_modern_ingress_gate(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            rc = main(["scan", "--cloud", "aws", "--rule", RULE, "--input",
                       str(ROOT / "examples/aws/modern-ingress"), "--format",
                       "json", "--fail-on", "high"])
        self.assertEqual(rc, 1)
        report = json.loads(output.getvalue())
        summary = report["summary"]
        self.assertEqual(summary["input_format"], "terraform_config_json")
        self.assertEqual(summary["resources_seen"], 7)
        self.assertEqual((summary["failed"], summary["passed"],
                          summary["skipped"], summary["errored"]), (2, 2, 1, 0))
