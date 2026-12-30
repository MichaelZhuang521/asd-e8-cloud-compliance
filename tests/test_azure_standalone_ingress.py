"""Tests for declaration-scoped Azure NSG ingress review."""
import contextlib
import io
import json
from pathlib import Path
import unittest

from asde8.cli import main
from asde8.engine.scanner import Scanner
from asde8.models import Status
from asde8.providers.static import load_static
from asde8.providers.static.hcl import parse_hcl
from asde8.providers.static.terraform_json import load_terraform_json
from asde8.rules import build_registry

RULE = "azure-nsg-005"
TYPE = "azurerm_network_security_rule"
BASE = {
    "direction": "Inbound", "access": "Allow", "protocol": "Tcp",
    "source_address_prefix": "Internet", "destination_address_prefix": "*",
    "source_port_range": "*", "destination_port_range": "22",
}
FIXTURE = Path(__file__).resolve().parents[1] / "examples/azure/standalone-ingress"


def scan(attrs, mode="source"):
    if mode == "source":
        doc = {"resource": {TYPE: {"test": attrs}}}
    else:
        resource = {"type": TYPE, "name": "test", "mode": "managed",
                    "address": TYPE + ".test", "values": attrs}
        doc = {mode: {"root_module": {"resources": [resource]}}}
    resources = load_terraform_json(json.dumps(doc))
    return Scanner(build_registry()).scan(resources, cloud="azure", rule_ids=[RULE]).findings[0]


class AzureStandaloneIngressTest(unittest.TestCase):
    def test_source_addresses(self):
        for address, expected in (
            ("Internet", Status.FAIL), ("0.0.0.0/0", Status.FAIL), ("::/0", Status.FAIL),
            ("*", Status.FAIL), ("192.0.2.0/24", Status.PASS), ("2001:db8::/32", Status.PASS),
            ("0.0.0.0", Status.PASS), ("VirtualNetwork", Status.SKIP),
            ("${var.source}", Status.SKIP), ("10.0.0.1/24", Status.SKIP),
            ("", Status.SKIP), ({"expression": "x"}, Status.SKIP),
        ):
            with self.subTest(address=address):
                self.assertEqual(scan({**BASE, "source_address_prefix": address}).status, expected)

    def test_destination_ports(self):
        for value, expected in (("443", Status.PASS), ("*", Status.FAIL), ("20-30", Status.FAIL),
                                ("0-65535", Status.FAIL), ("7000-7003", Status.FAIL),
                                ("65535", Status.PASS), ("65536", Status.SKIP), ("24-22", Status.SKIP),
                                ("22,3389", Status.SKIP), ("${var.port}", Status.SKIP),
                                (22, Status.SKIP), (None, Status.SKIP)):
            with self.subTest(value=value):
                self.assertEqual(scan({**BASE, "destination_port_range": value}).status, expected)

    def test_lists(self):
        row = scan({**BASE, "source_address_prefix": None,
                    "source_address_prefixes": ["192.0.2.0/24", "::/0"],
                    "destination_port_range": "", "destination_port_ranges": ["443", "3389"]})
        self.assertEqual(row.status, Status.FAIL)
        self.assertEqual(row.evidence["sensitive_ports"], [3389])
        self.assertEqual(row.evidence["sources"], ["::/0"])

    def test_invalid_and_ambiguous_fields_skip(self):
        for updates in ({"source_address_prefixes": ["192.0.2.0/24"]},
                        {"destination_port_ranges": ["443"]},
                        {"source_address_prefix": None, "source_address_prefixes": ["192.0.2.0/24", None]},
                        {"source_application_security_group_ids": ["${var.asg}"]},
                        {"destination_address_prefix": "${var.dest}"},
                        {"destination_application_security_group_ids": ["${var.asg}"]},
                        {"source_port_range": "70000"}, {"protocol": "${var.proto}"},
                        {"protocol": "Icmp"}, {"direction": "Outbound"}, {"access": "Deny"}):
            with self.subTest(updates=updates):
                self.assertEqual(scan({**BASE, **updates}).status, Status.SKIP)

    def test_all_protocol_and_udp(self):
        for protocol in ("*", "Udp"):
            self.assertEqual(scan({**BASE, "protocol": protocol}).status, Status.FAIL)

    def test_plan_and_state(self):
        for mode in ("planned_values", "values"):
            with self.subTest(mode=mode):
                finding = scan(BASE, mode)
                self.assertEqual(finding.status, Status.FAIL)
                self.assertTrue(finding.message.startswith("Declaration only:"))
                self.assertEqual(scan({**BASE, "source_address_prefix": None}, mode).status, Status.SKIP)

    def test_hcl(self):
        text = f'''resource "{TYPE}" "test" {{
            direction = "Inbound"
            access = "Allow"
            protocol = "Tcp"
            source_address_prefix = "Internet"
            destination_address_prefix = "*"
            source_port_range = "*"
            destination_port_ranges = ["443", "3389"]
        }}'''
        result = Scanner(build_registry()).scan(parse_hcl(text), cloud="azure", rule_ids=[RULE])
        self.assertEqual(result.findings[0].status, Status.FAIL)
        self.assertEqual(result.findings[0].evidence["sensitive_ports"], [3389])

    def test_absent_inline_rules_no_false_pass(self):
        doc = {"values": {"root_module": {"resources": [
            {"type": "azurerm_network_security_group", "mode": "managed", "name": "test",
             "address": "azurerm_network_security_group.test", "values": {"security_rule": []}},
            {"type": TYPE, "mode": "managed", "name": "test", "address": TYPE + ".test", "values": BASE},
        ]}}}
        resources = load_terraform_json(json.dumps(doc))
        result = Scanner(build_registry()).scan(resources, cloud="azure", rule_ids=["azure-nsg-001", "azure-nsg-002", RULE])
        self.assertEqual([f.status for f in result.findings], [Status.SKIP, Status.SKIP, Status.FAIL])

    def test_fixture_and_cli(self):
        resources = load_static(str(FIXTURE))
        self.assertEqual(len(resources), 8)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = main(["scan", "--cloud", "azure", "--rule", RULE, "--input", str(FIXTURE),
                       "--format", "json", "--fail-on", "high"])
        self.assertEqual(rc, 1)
        summary = json.loads(out.getvalue())["summary"]
        self.assertEqual((summary["passed"], summary["failed"], summary["skipped"], summary["errored"]), (2, 2, 2, 0))
        self.assertEqual(summary["input_format"], "terraform_config_json")

    def test_rule_is_static_only(self):
        selected = build_registry().select(cloud="azure", engine="live")
        self.assertFalse(any(rule.metadata.rule_id == RULE for rule in selected))
