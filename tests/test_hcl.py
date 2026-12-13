"""Tests for the dependency-free HCL parser."""

import unittest

from asde8.providers.static.hcl import parse_hcl


class HclParserTest(unittest.TestCase):
    def test_parses_resource_and_nested_blocks(self):
        src = '''
        resource "aws_security_group" "web" {
          name = "web"
          ingress {
            from_port   = 22
            to_port     = 22
            protocol    = "tcp"
            cidr_blocks = ["0.0.0.0/0"]
          }
        }
        '''
        resources = parse_hcl(src)
        self.assertEqual(len(resources), 1)
        r = resources[0]
        self.assertEqual(r.type, "aws_security_group")
        self.assertEqual(r.name, "web")
        self.assertEqual(r.address, "aws_security_group.web")
        self.assertEqual(r.cloud, "aws")
        ingress = r.attributes["ingress"]
        self.assertEqual(ingress["from_port"], 22)
        self.assertEqual(ingress["cidr_blocks"], ["0.0.0.0/0"])

    def test_repeated_blocks_become_a_list(self):
        src = '''
        resource "azurerm_network_security_group" "x" {
          security_rule { priority = 100 }
          security_rule { priority = 200 }
        }
        '''
        r = parse_hcl(src)[0]
        self.assertIsInstance(r.attributes["security_rule"], list)
        self.assertEqual(len(r.attributes["security_rule"]), 2)

    def test_heredoc(self):
        src = '''
        resource "aws_iam_policy" "p" {
          policy = <<-EOF
          {"Version": "2012-10-17"}
          EOF
        }
        '''
        r = parse_hcl(src)[0]
        self.assertIn("2012-10-17", r.attributes["policy"])

    def test_comments_and_bool(self):
        src = '''
        # line comment
        resource "aws_db_instance" "d" {
          storage_encrypted = true // trailing comment
          /* block
             comment */
          publicly_accessible = false
        }
        '''
        r = parse_hcl(src)[0]
        self.assertIs(r.attributes["storage_encrypted"], True)
        self.assertIs(r.attributes["publicly_accessible"], False)

    def test_function_call_kept_opaque(self):
        src = '''
        resource "aws_backup_plan" "b" {
          schedule = cron(0 2 * * ? *)
        }
        '''
        r = parse_hcl(src)[0]
        self.assertEqual(r.attributes["schedule"], "cron(0 2 * * ? *)")

    def test_ignores_non_resource_blocks(self):
        src = '''
        provider "aws" {
          region = "ap-southeast-2"
        }
        variable "env" {
          default = "prod"
        }
        resource "aws_s3_bucket" "b" {
          bucket = "demo"
        }
        '''
        resources = parse_hcl(src)
        self.assertEqual([r.type for r in resources], ["aws_s3_bucket"])


if __name__ == "__main__":
    unittest.main()

