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
| aws-sg-002 | Inline and standalone security group rules do not allow unrestricted egress | - | 1182 | medium | static/live |
| aws-sg-003 | Legacy and modern standalone ingress rules do not expose sensitive ports | - | 1182 | high | static/live |
| aws-vpc-001 | Exact VPC flow-log declaration with ALL traffic | - | 1405 | medium | static |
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
| azure-nsg-003 | Exact workload subnet-to-NSG association evidence | - | 1181 | medium | static |
| azure-nsg-004 | NSG flow logs are enabled | - | 1405 | medium | static/live |
| azure-nsg-005 | Standalone NSG ingress declarations do not allow listed sensitive ports from internet-wide sources | - | 1182 | high | static |
| azure-nsg-006 | Standalone NSG outbound declarations do not allow all protocols and ports to internet-wide destinations | - | 1182 | medium | static |
| azure-storage-001 | Storage accounts require TLS 1.2 or higher | - | 1139 | high | static/live |
| azure-storage-002 | Storage accounts disallow public blob access | - | 0520 | high | static/live |
| azure-storage-003 | Storage accounts enforce HTTPS-only traffic | - | 1139 | medium | static/live |
| azure-keyvault-001 | Key Vaults enable purge protection and soft delete | - | 1080 | high | static/live |
| azure-sql-001 | SQL servers require TLS 1.2 or higher | - | 1139 | high | static/live |
| azure-sql-002 | SQL servers disable public network access | - | 1182 | high | static/live |
| azure-backup-001 | Recovery Services vaults are defined | 8 | 0119 | medium | static/live |
| azure-mfa-001 | Conditional access requires MFA for privileged accounts | 7 | 1401 | high | live |


### Standalone AWS ingress evidence

`aws-sg-003` supports literal-source IPv4/IPv6 review in both the legacy
`aws_security_group_rule` and modern `aws_vpc_security_group_ingress_rule`
schemas. The [AWS provider reference](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/vpc_security_group_ingress_rule)
defines the modern single source, protocol and port-bound fields. In the
[December 2026 ISM networking guidance](https://www.cyber.gov.au/ism/2026-12/guidelines-for-networking),
ISM-1182 requires that traffic flows within/between network segments be limited
to business needs. Detection of internet-wide sensitive-port or all-protocol
ingress addresses one observable risk under this control; it does not assess
all business requirements, traffic paths, or compensating controls. The
Essential Eight does not map directly to this check. The synthetic mixed
scenario in `examples/aws/modern-ingress` demonstrates pass, fail and skip
results without connecting to AWS. No deployment is required or recommended.

### Standalone AWS egress evidence

`aws-sg-002` now reviews the explicit legacy `aws_security_group_rule`
egress and modern `aws_vpc_security_group_egress_rule` schemas.
[Terraform provider documentation](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/vpc_security_group_egress_rule)
defines modern destinations and the all-protocol sentinel;
[AWS outbound traffic guidance](https://docs.aws.amazon.com/prescriptive-guidance/latest/secure-outbound-network-traffic/restricting-outbound-traffic.html)
recommends adjusting egress to application requirements. This supports
a narrow observable risk check under ISM-1182: all protocols explicitly
allowed to an IPv4 or IPv6 internet-wide prefix. It does not evaluate
cumulative permissions, routes, implicit defaults, DNS exceptions,
business-required flows or application-layer controls. As with the
ingress rule, it does not establish Essential Eight maturity or full
ISM compliance. The synthetic mixed evidence fixture
`examples/aws/modern-egress` is for offline scanning only; no deployment
or cloud account is required.

### Standalone Azure NSG ingress evidence

`azure-nsg-005` follows the [AzureRM standalone resource schema](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/network_security_rule)
and [Microsoft's NSG rule guidance](https://learn.microsoft.com/en-us/azure/virtual-network/network-security-groups-overview).
It detects one observable risk under [December 2026 ISM-1182](https://www.cyber.gov.au/ism/2026-12/guidelines-for-networking):
explicit inbound Allows permitting listed sensitive destination ports from
internet-wide sources. The control calls for traffic flows within and
between segments to be limited to business needs; this scanner cannot
determine those needs, effective connectivity, rule precedence or
compensating controls. There is no direct Essential Eight mapping. Only
standalone, literal declarations are assessed by this rule. It is static
only, not an Azure deployment, live assessment, or full ISM certification.

### Standalone Azure NSG egress evidence

`azure-nsg-006` targets one observable risk under [ISM-1182, December 2026](https://www.cyber.gov.au/ism/2026-12/guidelines-for-networking):
an explicitly unrestricted outbound Allow declaration. The [AzureRM schema](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/network_security_rule)
defines singular/plural address and port fields; Microsoft documents [default
outbound allowances and NSG evaluation](https://learn.microsoft.com/en-us/azure/virtual-network/network-security-group-how-it-works).
The scan is not a review of default rules, effective priority, business needs,
or other compensating controls. No direct Essential Eight mapping applies.


### Azure subnet association evidence

The [December 2026 ISM networking guidance](https://www.cyber.gov.au/ism/2026-12/guidelines-for-networking)
requires zoning based on criticality under ISM-1181. The [AzureRM association
schema](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/subnet_network_security_group_association)
allows a subnet ID to be linked to an NSG ID. `azure-nsg-003` checks only an
unambiguous standalone declaration linking a supplied subnet and NSG; unknown
or omitted evidence is SKIP. Azure's [GatewaySubnet exception](https://learn.microsoft.com/en-us/azure/vpn-gateway/vpn-gateway-howto-vnet-vnet-resource-manager-portal)
is excluded from the workload check. This neither evaluates effective NSG
rule policy nor establishes business-critical network zone segregation. There
is no direct Essential Eight maturity mapping.

### VPC flow-log declaration evidence

The [December 2026 ISM security assurance guidance](https://www.cyber.gov.au/ism/2026-12/guidelines-for-security-assurance)
describes ISM-1405 as a centralised event logging facility; an AWS flow-log
declaration is only partial configuration evidence, not proof of centralised
delivery. [AWS flow log basics](https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs-basics.html)
distinguish accepted, rejected and all traffic; the [Terraform resource schema](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/flow_log)
distinguishes VPC-wide logs from subnet, ENI and transit gateway logs.
The rule requires a single explicit ALL declaration targeting the exact VPC.
It does not aggregate separate ACCEPT and REJECT declarations or infer that a
missing declaration means no external log. It does not assess actual log
delivery, destination security, retention, centralised processing, effective
access controls, or Essential Eight maturity. The live provider does not
collect VPC flow logs; the rule is static only.
