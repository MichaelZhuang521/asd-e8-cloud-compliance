"""Regression tests of standalone, explicitly unrestricted outbound NSG rules."""
import contextlib
import io
import json
from pathlib import Path
import unittest

from asde8.cli import main
from asde8.engine.scanner import Scanner
from asde8.models import Status
from asde8.providers.static.hcl import parse_hcl
from asde8.providers.static.terraform_json import load_terraform_json
from asde8.rules import build_registry

RULE = "azure-nsg-006"
TYPE = "azurerm_network_security_rule"
BASE = dict(direction="Outbound", access="Allow", protocol="*",
            source_address_prefix="10.0.0.0/24", destination_address_prefix="Internet",
            source_port_range="*", destination_port_range="*")
FIXTURE = Path(__file__).resolve().parents[1] / "examples/azure/standalone-egress"


def scan(attrs, mode="source"):
    resource = {"type": TYPE, "name": "test", "mode": "managed",
                "address": TYPE + ".test", "values": attrs}
    doc = ({"resource": {TYPE: {"test": attrs}}} if mode == "source"
           else {mode: {"root_module": {"resources": [resource]}}})
    return Scanner(build_registry()).scan(load_terraform_json(json.dumps(doc)),
                           cloud="azure", rule_ids=[RULE]).findings[0]


class AzureStandaloneEgressTest(unittest.TestCase):
    def test_destinations(self):
        for value, expected in (
            ("Internet", Status.FAIL), ("*", Status.FAIL), ("0.0.0.0/0", Status.FAIL),
            ("::/0", Status.FAIL), ("192.0.2.0/24", Status.PASS),
            ("2001:db8::/32", Status.PASS), ("VirtualNetwork", Status.SKIP),
            ("${var.destination}", Status.SKIP), ("10.0.0.1/24", Status.SKIP),
            ("0.0.0.0", Status.PASS), (None, Status.SKIP),
        ):
            with self.subTest(value=value):
                self.assertEqual(scan(dict(BASE, destination_address_prefix=value)).status, expected)

    def test_ports_and_protocol(self):
        for update, expected in (
            ({"protocol": "Tcp"}, Status.PASS), ({"protocol": "Udp"}, Status.PASS),
            ({"destination_port_range": "443"}, Status.PASS),
            ({"source_port_range": "1024-65535"}, Status.PASS),
            ({"destination_port_range": "0-65535"}, Status.FAIL),
            ({"destination_port_range": "0-65536"}, Status.SKIP),
            ({"protocol": "${var.protocol}"}, Status.SKIP),
            ({"protocol": "Icmp"}, Status.SKIP),
        ):
            with self.subTest(update=update):
                self.assertEqual(scan({**BASE, **update}).status, expected)

    def test_port_range_union(self):
        for values, expected in (
            (["32768-65535", "0-32767"], Status.FAIL),
            (["0-100", "101-65535", "50-70"], Status.FAIL),
            (["0-100", "102-65535"], Status.PASS),
            (["0-65535", "${var.port}"], Status.SKIP),
        ):
            with self.subTest(values=values):
                self.assertEqual(scan(dict(BASE, destination_port_range=None,
                                           destination_port_ranges=values)).status, expected)

    def test_unknown_and_conflicts(self):
        for update in (
            {"source_address_prefix": "${var.source}"},
            {"destination_address_prefixes": ["192.0.2.0/24"]},
            {"destination_application_security_group_ids": ["${var.group}"]},
            {"source_port_ranges": ["*"]},
            {"direction": "Inbound"}, {"access": "Deny"},
        ):
            with self.subTest(update=update):
                self.assertEqual(scan({**BASE, **update}).status, Status.SKIP)

    def test_plural_destinations_and_evidence(self):
        finding = scan(dict(BASE, destination_address_prefix=None,
                            destination_address_prefixes=["192.0.2.0/24", "::/0"]))
        self.assertEqual(finding.status, Status.FAIL)
        self.assertEqual(finding.evidence["destinations"], ["::/0"])

    def test_plan_state(self):
        for mode in ("planned_values", "values"):
            with self.subTest(mode=mode):
                finding = scan(BASE, mode)
                self.assertEqual(finding.status, Status.FAIL)
                self.assertTrue(finding.message.startswith("Declaration only:"))
                self.assertEqual(scan(dict(BASE, destination_address_prefix=None), mode).status, Status.SKIP)

    def test_hcl(self):
        body = "\n".join(f'{k} = {json.dumps(v)}' for k,v in BASE.items())
        resources = parse_hcl(f'resource "{TYPE}" "test" {{\n{body}\n}}')
        result = Scanner(build_registry()).scan(resources, cloud="azure", rule_ids=[RULE])
        self.assertEqual(result.findings[0].status, Status.FAIL)

    def test_cli(self):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            rc = main(["scan", "--cloud", "azure", "--rule", RULE, "--input", str(FIXTURE),
                       "--format", "json", "--fail-on", "medium"])
        self.assertEqual(rc, 1)
        s = json.loads(stdout.getvalue())["summary"]
        self.assertEqual((s["resources_seen"],s["passed"],s["failed"],s["skipped"],s["errored"]), (8,2,2,2,0))

    def test_static_only(self):
        self.assertFalse(any(r.metadata.rule_id == RULE for r in build_registry().select(cloud="azure",engine="live")))
