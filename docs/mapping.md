# Framework mapping

Every rule is anchored to an Essential Eight strategy and/or an ISM control.

## Sources

| Framework | Reference |
|---|---|
| Essential Eight strategies | [cyber.gov.au - Essential Eight](https://www.cyber.gov.au/resources-business-and-government/essential-cyber-security/essential-eight) |
| Information Security Manual | [cyber.gov.au - ISM](https://www.cyber.gov.au/resources-business-and-government/essential-cyber-security/ism) |
| E8 on AWS | [AWS Prescriptive Guidance](https://docs.aws.amazon.com/prescriptive-guidance/latest/essential-eight-maturity/welcome.html) |
| ISM in Azure Policy | [Microsoft - Australia ISM PROTECTED](https://learn.microsoft.com/azure/governance/policy/samples/australia-ism) |

> **Note:** the ACSC periodically renumbers ISM controls.  The identifiers
> below were checked against the ISM OSCAL catalog and Microsoft's
> regulatory-compliance mapping, but confirm them against the current ISM
> before relying on them in a formal assessment.

## Essential Eight strategies

| # | Strategy |
|---|---|
| 1 | Application control |
| 2 | Patch applications |
| 3 | Configure Microsoft Office macro settings |
| 4 | User application hardening |
| 5 | Restrict administrative privileges |
| 6 | Patch operating systems |
| 7 | Multi-factor authentication |
| 8 | Regular backups |

## ISM controls referenced

| ID | Title |
|---|---|
| ISM-0119 | Regular backups - retention and restoration |
| ISM-0520 | Network access controls |
| ISM-1080 | Encrypting data at rest |
| ISM-1139 | Use of Transport Layer Security |
| ISM-1181 | Network segmentation and segregation |
| ISM-1182 | Network access controls within and between segments |
| ISM-1401 | Multi-factor authentication |
| ISM-1405 | Centralised event logging |

## AWS rules

| Rule | Check | E8 | ISM | Severity | Engine |
|---|---|---|---|---|---|
| aws-sg-001 | Security groups do not expose sensitive ports to the internet | - | 1182, 0520 | high | static/live |
| aws-sg-002 | Security groups do not allow unrestricted egress | - | 1182 | medium | static/live |
| aws-sg-003 | Standalone security group rules do not expose sensitive ports | - | 1182 | high | static/live |
| aws-vpc-001 | VPC flow logs are enabled | - | 1405, 1182 | medium | static/live |
| aws-s3-001 | S3 buckets are encrypted at rest | - | 1080 | high | static/live |
| aws-s3-002 | S3 buckets have public access blocked | - | 0520 | critical | static/live |
| aws-s3-003 | S3 buckets have versioning enabled | 8 | 0119 | medium | static/live |
| aws-iam-001 | IAM policies do not grant full administrative access | 5 | - | critical | static/live |
| aws-iam-002 | IAM users with console access have MFA enabled | 7 | 1401 | high | live |
| aws-iam-003 | AWS root account is protected (MFA, no access keys) | 7 | 1401 | critical | live |
| aws-cloudtrail-001 | CloudTrail is multi-region with log file validation | - | 1405 | high | static/live |
| aws-rds-001 | RDS instances are encrypted at rest | - | 1080 | high | static/live |
| aws-rds-002 | RDS instances are not publicly accessible | - | 1182 | high | static/live |
| aws-elb-001 | HTTPS/TLS listeners use a TLS 1.2+ security policy | - | 1139 | medium | static/live |
| aws-backup-001 | AWS Backup plans are defined | 8 | 0119 | medium | static/live |

## Azure rules

| Rule | Check | E8 | ISM | Severity | Engine |
|---|---|---|---|---|---|
| azure-nsg-001 | NSGs do not expose sensitive ports to the internet | - | 1182, 0520 | high | static/live |
| azure-nsg-002 | NSGs do not allow all inbound traffic from the internet | - | 1182 | high | static/live |
| azure-nsg-003 | Every subnet is associated with an NSG | - | 1181 | medium | static/live |
| azure-nsg-004 | NSG flow logs are enabled | - | 1405 | medium | static/live |
| azure-storage-001 | Storage accounts require TLS 1.2 or higher | - | 1139 | high | static/live |
| azure-storage-002 | Storage accounts disallow public blob access | - | 0520 | high | static/live |
| azure-storage-003 | Storage accounts enforce HTTPS-only traffic | - | 1139 | medium | static/live |
| azure-keyvault-001 | Key Vaults enable purge protection and soft delete | - | 1080 | high | static/live |
| azure-sql-001 | SQL servers require TLS 1.2 or higher | - | 1139 | high | static/live |
| azure-sql-002 | SQL servers disable public network access | - | 1182 | high | static/live |
| azure-backup-001 | Recovery Services vaults are defined | 8 | 0119 | medium | static/live |
| azure-mfa-001 | Conditional access requires MFA for privileged accounts | 7 | 1401 | high | live |

