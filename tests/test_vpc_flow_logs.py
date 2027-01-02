import unittest

from asde8.engine.base import RuleContext
from asde8.models import Resource, Status
from asde8.rules.aws.network import AwsVpcFlowLogsRule


def vpc(address="aws_vpc.main", **attrs):
    return Resource("aws", "aws_vpc", "main", address, attrs)


def flow(target, traffic="ALL", **attrs):
    return Resource("aws", "aws_flow_log", "log", "aws_flow_log.log",
                    dict(vpc_id=target, traffic_type=traffic, **attrs))


class VpcFlowLogTest(unittest.TestCase):
    def result(self, *resources):
        return AwsVpcFlowLogsRule().evaluate(RuleContext(list(resources)))[0]

    def test_hcl_exact_reference_pass(self):
        self.assertEqual(self.result(vpc(), flow("aws_vpc.main.id")).status, Status.PASS)

    def test_state_exact_id_pass(self):
        self.assertEqual(self.result(vpc(id="vpc-0123456789abcdef0"),
                                    flow("vpc-0123456789abcdef0")).status, Status.PASS)

    def test_suffix_and_bare_name_never_match(self):
        for target in ("module.other.aws_vpc.main.id", "main", "aws_vpc.main"):
            with self.subTest(target=target):
                self.assertEqual(self.result(vpc(), flow(target)).status, Status.SKIP)

    def test_invalid_id_never_match(self):
        self.assertEqual(self.result(vpc(id="fake"), flow("fake")).status, Status.SKIP)

    def test_partial_fail(self):
        for mode in ("ACCEPT", "REJECT"):
            finding = self.result(vpc(), flow("aws_vpc.main.id", mode))
            self.assertEqual(finding.status, Status.FAIL)
            self.assertEqual(finding.evidence["flow_log_addresses"], ["aws_flow_log.log"])

    def test_absent_or_unknown_skip(self):
        self.assertEqual(self.result(vpc()).status, Status.SKIP)
        self.assertEqual(self.result(vpc(), flow("aws_vpc.main.id", None)).status, Status.SKIP)

    def test_expansion_skip(self):
        self.assertEqual(self.result(vpc(count=1), flow("aws_vpc.main.id")).status, Status.SKIP)
        self.assertEqual(self.result(vpc(), flow("aws_vpc.main.id", for_each={})).status, Status.SKIP)

    def test_ambiguous_duplicate_id_skip(self):
        self.assertEqual(self.result(vpc(id="vpc-01234567"),
                                    vpc("module.x.aws_vpc.main", id="vpc-01234567"),
                                    flow("vpc-01234567")).status, Status.SKIP)

    def test_wrong_scope_skip(self):
        self.assertEqual(self.result(vpc(), flow("aws_vpc.main.id", subnet_id="subnet-01234567")).status, Status.SKIP)

    def test_known_all_with_unknown_pass(self):
        self.assertEqual(self.result(vpc(), flow("aws_vpc.main.id", None),
                                    flow("aws_vpc.main.id")).status, Status.PASS)
