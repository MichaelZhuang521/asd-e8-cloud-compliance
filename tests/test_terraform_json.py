"""Tests for Terraform plan/state JSON parsing."""

import json
import unittest

from asde8.providers.static.terraform_json import load_terraform_json


class TerraformJsonTest(unittest.TestCase):
    def test_state_values(self):
        state = {
            "values": {
                "root_module": {
                    "resources": [
                        {
                            "address": "aws_s3_bucket.data",
                            "mode": "managed",
                            "type": "aws_s3_bucket",
                            "name": "data",
                            "values": {"bucket": "company-data", "versioning": [{"enabled": True}]},
                        },
                        {
                            "address": "azurerm_storage_account.sa",
                            "mode": "managed",
                            "type": "azurerm_storage_account",
                            "name": "sa",
                            "values": {"min_tls_version": "TLS1_2"},
                        },
                    ]
                }
            }
        }
        resources = load_terraform_json(json.dumps(state))
        self.assertEqual(len(resources), 2)
        self.assertEqual(resources[0].cloud, "aws")
        self.assertEqual(resources[1].cloud, "azure")
        self.assertEqual(resources[1].attributes["min_tls_version"], "TLS1_2")

    def test_plan_resource_changes(self):
        plan = {
            "resource_changes": [
                {
                    "address": "aws_db_instance.db",
                    "mode": "managed",
                    "type": "aws_db_instance",
                    "name": "db",
                    "change": {"actions": ["create"], "after": {"storage_encrypted": False}},
                }
            ]
        }
        resources = load_terraform_json(json.dumps(plan))
        self.assertEqual(len(resources), 1)
        self.assertIs(resources[0].attributes["storage_encrypted"], False)

    def test_skips_data_resources(self):
        state = {
            "values": {
                "root_module": {
                    "resources": [
                        {
                            "address": "data.aws_ami.ubuntu",
                            "mode": "data",
                            "type": "aws_ami",
                            "name": "ubuntu",
                            "values": {},
                        }
                    ]
                }
            }
        }
        self.assertEqual(load_terraform_json(json.dumps(state)), [])


if __name__ == "__main__":
    unittest.main()

