"""Focused unit tests for individual rules."""

import unittest

from asde8.engine.base import RuleContext
from asde8.models import Resource, Status
from asde8.rules.aws.iam import AwsIamWildcardAdminRule
from asde8.rules.aws.security_groups import AwsSecurityGroupOpenIngressRule
from asde8.rules.azure.nsg import AzureNsgAllowAllRule


class RuleTest(unittest.TestCase):
    def test_aws_sg_open_ingress_fails(self):
        sg = Resource(
            cloud="aws",
            type="aws_security_group",
            name="x",
            address="aws_security_group.x",
            attributes={
                "ingress": [{"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}]
            },
        )
        findings = AwsSecurityGroupOpenIngressRule().evaluate(RuleContext([sg]))
        self.assertTrue(any(f.status is Status.FAIL for f in findings))

    def test_aws_sg_restricted_ingress_passes(self):
        sg = Resource(
            cloud="aws",
            type="aws_security_group",
            name="x",
            address="aws_security_group.x",
            attributes={
                "ingress": [{"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["203.0.113.0/24"]}]
            },
        )
        findings = AwsSecurityGroupOpenIngressRule().evaluate(RuleContext([sg]))
        self.assertTrue(all(f.status is Status.PASS for f in findings))

    def test_aws_iam_wildcard_admin_fails(self):
        policy = Resource(
            cloud="aws",
            type="aws_iam_policy",
            name="p",
            address="aws_iam_policy.p",
            attributes={
                "policy": '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}'
            },
        )
        findings = AwsIamWildcardAdminRule().evaluate(RuleContext([policy]))
        self.assertTrue(any(f.status is Status.FAIL for f in findings))

    def test_azure_nsg_allow_all_fails(self):
        nsg = Resource(
            cloud="azure",
            type="azurerm_network_security_group",
            name="n",
            address="azurerm_network_security_group.n",
            attributes={
                "security_rule": [
                    {
                        "direction": "Inbound",
                        "access": "Allow",
                        "protocol": "*",
                        "source_port_range": "*",
                        "destination_port_range": "*",
                        "source_address_prefix": "*",
                        "destination_address_prefix": "*",
                    }
                ]
            },
        )
        findings = AzureNsgAllowAllRule().evaluate(RuleContext([nsg]))
        self.assertTrue(any(f.status is Status.FAIL for f in findings))


if __name__ == "__main__":
    unittest.main()

