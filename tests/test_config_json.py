"""Regression tests for source JSON (not a Terraform plan/state)."""
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from asde8.cli import main
from asde8.engine.scanner import Scanner, ScanError
from asde8.models import Resource, Status
from asde8.providers.static import load_static
from asde8.providers.static.terraform_json import load_terraform_json
from asde8.rules import build_registry

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "examples" / "netopspilot"


def source(**blocks):
    return {"resource": blocks}


def scan(doc, rule_id):
    resources = load_terraform_json(json.dumps(doc))
    scanner = Scanner(build_registry())
    result = scanner.scan(resources, cloud="aws", rule_ids=[rule_id])
    return result.findings[0]


class ConfigJsonTest(unittest.TestCase):
    def test_fixture_file_and_directory(self):
        single = load_static(str(FIXTURE / "main.tf.json"))
        multiple = load_static(str(FIXTURE))
        self.assertEqual(single, multiple)
        self.assertEqual(len(single), 39)
        self.assertTrue(all(r.source_format == "terraform_config_json" for r in single))
        self.assertTrue(all(r.cloud == "aws" for r in single))
        result = Scanner(build_registry()).scan(single, cloud="aws")
        self.assertEqual(result.input_format, "terraform_config_json")
        self.assertEqual(result.resources_seen, 39)
        self.assertEqual({f.rule_id for f in result.findings if f.status == Status.PASS},
                         {"aws-vpc-001", "aws-s3-002"})
        self.assertFalse(any(f.status == Status.FAIL for f in result.findings))
        self.assertTrue(any(f.rule_id == "aws-cloudtrail-001" and f.status == Status.SKIP
                            for f in result.findings))

    def test_unrelated_and_ambiguous_json(self):
        for doc in ([], {"unknown": {}}, {"resource": {}, "values": {}},
                    {"resource": []}, source(aws_vpc={"bad": []}),
                    {"resource": {}, "module": {"child": {}}}):
            with self.subTest(doc=doc), self.assertRaises(ValueError):
                load_terraform_json(json.dumps(doc))

    def test_duplicates_and_expansion_fail(self):
        with self.assertRaises(ValueError):
            load_terraform_json('{"resource":{"aws_vpc":{"a":{},"a":{}}}}')
        for meta in ("count", "for_each", "dynamic"):
            with self.subTest(meta=meta), self.assertRaises(ValueError):
                load_terraform_json(json.dumps(source(aws_vpc={"a": {meta: 1}})))

    def test_flow_log_literal_and_unresolved(self):
        for target, traffic, expected in (
            ("${aws_vpc.main.id}", "ALL", Status.PASS),
            ("${aws_vpc.main.id}", "REJECT", Status.FAIL),
            ("${aws_vpc.main.id}", "${var.traffic}", Status.SKIP),
            ("${var.vpc}", "ALL", Status.SKIP),
            ("${aws_vpc.other.id}", "ALL", Status.SKIP),
        ):
            with self.subTest(target=target, traffic=traffic):
                row = scan(source(aws_vpc={"main": {}}, aws_flow_log={"main": {
                    "vpc_id": target, "traffic_type": traffic}}), "aws-vpc-001")
                self.assertEqual(row.status, expected)

    def test_public_access_flags(self):
        flags = dict(block_public_acls=True, block_public_policy=True,
                     ignore_public_acls=True, restrict_public_buckets=True)
        for value, expected in ((True, Status.PASS), (False, Status.FAIL), ("${var.flag}", Status.SKIP)):
            with self.subTest(value=value):
                row = scan(source(aws_s3_bucket={"main": {}},
                    aws_s3_bucket_public_access_block={"main": {
                        **flags, "bucket": "${aws_s3_bucket.main.id}", "block_public_policy": value}}),
                    "aws-s3-002")
                self.assertEqual(row.status, expected)

    def test_standalone_ingress_literal_and_unresolved(self):
        for net, port, status in (
            ("0.0.0.0/0", 22, Status.FAIL), ("::/0", 3389, Status.FAIL),
            ("0.0.0.0/0", 443, Status.PASS), ("10.0.0.0/8", 22, Status.PASS),
            ("${var.cidr}", 22, Status.SKIP), ("0.0.0.0/0", "${var.port}", Status.SKIP),
            ("0.0.0.0/0", 999999, Status.SKIP), ("0.0.0.0", 22, Status.SKIP),
        ):
            with self.subTest(net=net, port=port):
                row = scan(source(aws_security_group_rule={"main": {
                    "type": "ingress", "protocol": "tcp",
                    ("ipv6_cidr_blocks" if net == "::/0" else "cidr_blocks"): [net],
                    "from_port": port, "to_port": port}}), "aws-sg-003")
                self.assertEqual(row.status, status)

    def test_unhandled_rule_skipped_even_when_resource_exists(self):
        row = scan(source(aws_db_instance={"main": {"publicly_accessible": "${var.public}"}}),
                   "aws-rds-002")
        self.assertEqual(row.status, Status.SKIP)

    def test_mixed_and_duplicate_directories(self):
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder)
            (p / "main.tf.json").write_text(json.dumps(source(aws_vpc={"main": {}})))
            (p / "main.tf").write_text('resource "aws_vpc" "other" {}')
            with self.assertRaises(ScanError):
                load_static(folder)
            (p / "main.tf").unlink()
            (p / "copy.tf.json").write_text(json.dumps(source(aws_vpc={"main": {}})))
            with self.assertRaises(ScanError):
                load_static(folder)

    def test_library_rejects_mixed_evidence(self):
        resources = load_static(str(FIXTURE)) + [Resource("aws", "aws_vpc", "other", "aws_vpc.other")]
        with self.assertRaises(ScanError):
            Scanner(build_registry()).scan(resources)

    def _cli(self, path, *args):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            rc = main(["scan", "--input", str(path), "--cloud", "aws", "--format", "json", *args])
        return rc, stdout.getvalue(), stderr.getvalue()

    def test_cli_fixture(self):
        rc, out, _ = self._cli(FIXTURE)
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out)["summary"]["resources_seen"], 39)
        self.assertEqual(json.loads(out)["summary"]["input_format"], "terraform_config_json")

    def test_cli_empty_wrong_cloud_and_invalid_input(self):
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder) / "input.json"
            for doc in (source(), source(azurerm_virtual_network={"main": {}}), {"bogus": True}):
                p.write_text(json.dumps(doc))
                rc, out, err = self._cli(p)
                self.assertEqual(rc, 2)
                self.assertEqual(out, "")
                self.assertIn("error:", err)

    def test_cli_all_skips_cannot_clear_ci_gate(self):
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder) / "main.tf.json"
            p.write_text(json.dumps(source(aws_vpc={"main": {}})))
            rc, out, err = self._cli(p, "--fail-on", "high")
            self.assertEqual(rc, 2)
            self.assertEqual(json.loads(out)["summary"]["passed"], 0)
            self.assertIn("no conclusive", err)

    def test_cli_literal_failure(self):
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder) / "main.tf.json"
            p.write_text(json.dumps(source(aws_security_group_rule={"bad": {
                "type": "ingress", "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"],
                "from_port": 22, "to_port": 22}})))
            rc, out, _ = self._cli(p, "--fail-on", "high")
            self.assertEqual(rc, 1)
            self.assertEqual(json.loads(out)["summary"]["failed"], 1)


if __name__ == "__main__":
    unittest.main()
