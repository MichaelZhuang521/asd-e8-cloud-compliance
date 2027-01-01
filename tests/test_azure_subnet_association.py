"""Exact association evidence; no inference from absent or unresolved records."""
import contextlib
import io
import json
import unittest
from pathlib import Path

from asde8.cli import main
from asde8.engine.scanner import Scanner
from asde8.models import Status
from asde8.providers.static.hcl import parse_hcl
from asde8.providers.static.terraform_json import load_terraform_json
from asde8.rules import build_registry

RULE = "azure-nsg-003"
SUBNET = "azurerm_subnet"
NSG = "azurerm_network_security_group"
ASSOC = "azurerm_subnet_network_security_group_association"
PREFIX = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/example/providers/Microsoft.Network/"
SID = PREFIX + "virtualNetworks/vnet/subnets/app"
GID = PREFIX + "networkSecurityGroups/app"
FIXTURE = Path(__file__).resolve().parents[1] / "examples/azure/subnet-associations"


def scan(resources):
    return Scanner(build_registry()).scan(resources, cloud="azure", rule_ids=[RULE]).findings


def config(subnet=None, target="${azurerm_network_security_group.app.id}",
           source="${azurerm_subnet.app.id}", duplicate=False, group=True):
    res = {SUBNET: {"app": {"name": "app"} if subnet is None else subnet},
           NSG: {"app": {"name": "app"}} if group else {},
           ASSOC: {"link": {"subnet_id": source, "network_security_group_id": target}}}
    if duplicate:
        res[ASSOC]["link2"] = dict(res[ASSOC]["link"])
    return scan(load_terraform_json(json.dumps({"resource":res})))[0]


class SubnetNsgTest(unittest.TestCase):
    def test_exact_symbolic_association(self):
        row = config()
        self.assertEqual(row.status, Status.PASS)
        self.assertIn("azurerm_network_security_group.app", row.message)
        self.assertIn(ASSOC+".link", row.message)

    def test_targets_not_guessed(self):
        for val in (None, "${var.group}", "app", NSG+".app.id", "${"+NSG+".other.id}", GID):
            with self.subTest(val=val):
                self.assertEqual(config(target=val).status, Status.SKIP)
        self.assertEqual(config(group=False).status, Status.SKIP)

    def test_subnet_reference_not_guessed(self):
        for val in ("app", "${"+SUBNET+".other.id}", "${module.network.app.id}", "${var.subnet}"):
            self.assertEqual(config(source=val).status, Status.SKIP)

    def test_duplicate_and_unknown_associations(self):
        self.assertEqual(config(duplicate=True).status, Status.SKIP)
        self.assertEqual(config(subnet={"name":"${var.name}"}).status, Status.SKIP)

    def test_gateway_exception(self):
        row = config(subnet={"name":"GatewaySubnet"})
        self.assertEqual(row.status, Status.SKIP)
        self.assertIn("unsupported",row.message)

    def test_evaluated_full_id_and_case(self):
        for mode in ("planned_values","values"):
            resources = [
                {"mode":"managed","type":SUBNET,"name":"app","address":"module.x."+SUBNET+".app","values":{"name":"app","id":SID}},
                {"mode":"managed","type":SUBNET,"name":"app","address":"module.y."+SUBNET+".app","values":{"name":"app","id":SID.replace("/vnet/","/other/")}},
                {"mode":"managed","type":NSG,"name":"app","address":"module.x."+NSG+".app","values":{"name":"app","id":GID}},
                {"mode":"managed","type":ASSOC,"name":"link","address":ASSOC+".link","values":{"subnet_id":SID.upper(),"network_security_group_id":GID.lower()}}
            ]
            doc = {mode:{"root_module":{"resources":resources}}}
            rows=scan(load_terraform_json(json.dumps(doc)))
            self.assertEqual([r.status for r in rows],[Status.PASS,Status.SKIP])
            resources[-1]["values"]["network_security_group_id"] = None
            self.assertEqual(scan(load_terraform_json(json.dumps(doc)))[0].status,Status.SKIP)

    def test_hcl_exact_reference(self):
        hcl = f'''resource "{SUBNET}" "app" {{ name = "app" }}
        resource "{NSG}" "app" {{ name = "app" }}
        resource "{ASSOC}" "link" {{ subnet_id = {SUBNET}.app.id network_security_group_id = {NSG}.app.id }}
        '''
        self.assertEqual(scan(parse_hcl(hcl))[0].status,Status.PASS)
        self.assertEqual(scan(parse_hcl(hcl.replace("subnet_id =", "count = 0 subnet_id =")))[0].status,Status.SKIP)

    def test_cli_mixed_fixture(self):
        out=io.StringIO()
        with contextlib.redirect_stdout(out):
            code=main(["scan","--cloud","azure","--rule",RULE,"--input",str(FIXTURE),"--format","json","--fail-on","medium"])
        self.assertEqual(code,0)
        s=json.loads(out.getvalue())["summary"]
        self.assertEqual((s["passed"],s["skipped"],s["failed"],s["errored"]),(1,4,0,0))
