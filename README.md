# asd-e8-cloud-compliance

Automated compliance checks for **AWS** and **Azure** against the
[ASD **Essential Eight**](https://www.cyber.gov.au/resources-business-and-government/essential-cyber-security/essential-eight)
and the [ACSC **Information Security Manual (ISM)**](https://www.cyber.gov.au/resources-business-and-government/essential-cyber-security/ism)
cloud controls.

[![CI](https://github.com/MichaelZhuang521/asd-e8-cloud-compliance/actions/workflows/ci.yml/badge.svg)](https://github.com/MichaelZhuang521/asd-e8-cloud-compliance/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/)

`asde8` scans infrastructure-as-code (Terraform plan/state JSON, limited configuration `.tf.json` and `.tf`
files) **or** live cloud accounts, and reports which controls you pass or fail
— including VPC / VNet segmentation, security groups / NSGs, IAM least
privilege, MFA, encryption at rest, TLS configuration, logging, and backups.

---

## Why this exists

The Essential Eight is primarily an *endpoint and identity* framework — the
ACSC states it was **not** designed for cloud environments.  Network-level
controls such as VPC segmentation, security groups and TLS live in the
**ISM**.  AWS publishes official guidance
([*Achieving Essential Eight maturity on AWS*](https://docs.aws.amazon.com/prescriptive-guidance/latest/essential-eight-maturity/welcome.html))
that re-interprets the eight strategies for the cloud.

This project bridges the two:

* every check is anchored to an **Essential Eight strategy** and/or an
  **ISM control identifier** (see [docs/mapping.md](docs/mapping.md));
* **network / cloud-native** checks (VPC, security groups, NSGs, TLS,
  encryption at rest, logging) map to ISM cloud controls;
* **identity / backup** checks (MFA, least privilege, backups) map to the
  Essential Eight strategies.

## Features

- **Two engines, shared rule metadata.** Static HCL/plan/state and live
  providers emit a normalised `Resource` model; unevaluated configuration JSON
  uses a conservative subset of source checks.
- **Zero-dependency static scanning.** The static engine and HCL parser use
  only the Python standard library.
- **29 built-in rules** (15 AWS + 14 Azure) across networking, storage,
  identity, encryption, logging and backups.
- **Multiple outputs:** human-readable console, JSON, SARIF 2.1.0, and
  Markdown.
- **CI-friendly:** fail the build on a configurable severity, emit SARIF for
  GitHub code scanning.

## Quick start

```bash
# 1. Install (the core has no runtime dependencies)
pip install .

# 2. Scan Terraform source
asde8 scan --engine static --input ./examples/aws/non-compliant

# 3. Scan a Terraform plan or state
terraform plan -out=tfplan && terraform show -json tfplan > plan.json
asde8 scan --engine static --input plan.json --format json

# 4. Scan a live AWS account (requires the 'live' extra + credentials)
pip install '.[live]'
asde8 scan --engine live --cloud aws --profile my-profile --region ap-southeast-2
```

### Example output

```
ASD Essential Eight + ISM Cloud Compliance - Scan Report
==============================================================
Engine: static   Cloud: aws   Rules: 13   Resources: 4

FAILURES (10)
--------------------------------------------------------------
  [CRITICAL] aws-iam-001  IAM policies do not grant full administrative access
      aws_iam_policy.admin
      -> Policy grants Allow on * for * resources
  [HIGH] aws-sg-001  Security groups do not expose sensitive ports to the internet
      aws_security_group.bad
      -> 2 ingress rule(s) expose sensitive ports to the internet
  ...

Summary: 0 passed, 10 failed, 0 skipped, 0 errored
```

## Supported checks

| Category | AWS | Azure |
|---|---|---|
| Network segmentation | - | Subnet → NSG association (`azure-nsg-003`) |
| Security groups / NSGs | open ingress & egress (`aws-sg-001..003`) | sensitive ports, allow-all, flow logs and standalone ingress/egress (`azure-nsg-001..006`) |
| Storage | S3 encryption, public access block, versioning | TLS 1.2, public blob access, HTTPS-only |
| Identity | wildcard-admin policies, MFA, root account | conditional-access MFA |
| Encryption at rest | RDS encryption, S3 encryption | Key Vault purge protection |
| TLS | HTTPS/TLS listener policies | storage & SQL TLS 1.2 |
| Logging | CloudTrail multi-region + validation; VPC flow-log declarations (`aws-vpc-001`) | NSG flow logs |
| Backups | AWS Backup plans | Recovery Services vaults |

The full, per-rule framework mapping is in [docs/mapping.md](docs/mapping.md).

## Architecture

```
                  ┌────────────────────────────┐
                  │          asde8 CLI         │
                  └────────────┬───────────────┘
                               │
            ┌──────────────────┼───────────────────┐
            │                                     │
   ┌────────▼─────────┐                 ┌─────────▼────────┐
   │  Static engine   │                 │   Live engine    │
   │ .tf / plan/state │                 │ boto3 / azure mgmt│
   │ (HCL + JSON)     │                 │      SDKs        │
   └────────┬─────────┘                 └─────────┬────────┘
            │                                     │
            │     normalised Resource objects     │
            └──────────────────┬──────────────────┘
                               │
                     ┌─────────▼─────────┐
                     │    Rule engine    │
                     │ (29 rules)        │
                     └─────────┬─────────┘
                               │
                     ┌─────────▼─────────┐
                     │    Reporters      │
                     │ console/json/     │
                     │ sarif/markdown    │
                     └───────────────────┘
```

See [docs/architecture.md](docs/architecture.md) for details and
[docs/usage.md](docs/usage.md) for every CLI option.

## Project structure

```
src/asde8/
├── cli.py            # argparse CLI
├── models.py         # Resource / Finding / RuleMetadata / Severity
├── framework.py      # E8 strategies + ISM control registry
├── engine/           # Rule base, registry, scanner
├── providers/
│   ├── static/       # HCL parser + Terraform plan/state JSON
│   └── live/         # boto3 (AWS) + azure-mgmt (Azure)
├── rules/            # 29 rules (aws/ + azure/)
└── reporting/        # console / JSON / SARIF / Markdown
examples/             # compliant + non-compliant Terraform per cloud
tests/                # stdlib unittest suite
```

## Contributing

PRs and issues are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md).  New rules
are a ~15-line class; read
[docs/architecture.md#adding-a-rule](docs/architecture.md#adding-a-rule).

## License

[Apache License 2.0](LICENSE).

## Disclaimer

This is an independent open-source project.  It is **not** affiliated with,
endorsed by, or maintained by the Australian Signals Directorate (ASD) or the
Australian Cyber Security Centre (ACSC).  ISM control identifiers are subject
to change — always verify them against the current ISM before using this tool
in a formal assessment.


## NetOpsPilot integration: Terraform configuration JSON

The static engine accepts unevaluated `.tf.json` source generated by
[NetOpsPilot](https://github.com/MichaelZhuang521/NetOpsPilot), without
Terraform credentials, provider calls, or a deployment. Source JSON is
not a `terraform show -json` plan/state and is deliberately assessed by a
separate, conservative source-review path.

```bash
# From the NetOpsPilot checkout (synthetic example):
python -m app.aws_network export tgw_policy > /tmp/netops-main.tf.json
# From this project's installed CLI:
asde8 scan --cloud aws --input /tmp/netops-main.tf.json --format json

# Or use a checked-in, standalone reproduction:
asde8 scan --cloud aws --input examples/netopspilot/main.tf.json --format json
asde8 scan --cloud aws --input examples/netopspilot --format console
```

The bundled fixture was exported from NetOpsPilot
[407c4ed](https://github.com/MichaelZhuang521/NetOpsPilot/commit/407c4ed5363f4ed75bf4cefcc128591c513770d9).
It contains 39 synthetic AWS resource declarations, not deployed resources.
For the current rule set the report has two source-only passes (explicit
ALL VPC flow logs and four S3 public access block flags), 11 skipped checks,
zero failures and zero errors. The report is tagged
`input_format: "terraform_config_json"`.

Seven rules have conservative configuration JSON checks:

| Rule | Source evidence accepted |
|---|---|
| `aws-vpc-001` | Exact symbolic VPC ID reference and literal `ALL` traffic type |
| `aws-s3-002` | Exact bucket reference and four explicit boolean protection flags |
| `aws-sg-002` | Legacy `aws_security_group_rule` egress or modern `aws_vpc_security_group_egress_rule`: literal IPv4/IPv6 CIDRs and supported protocol; detects all-protocol internet-wide destinations |
| `aws-sg-003` | Legacy `aws_security_group_rule` ingress or modern `aws_vpc_security_group_ingress_rule`: literal IPv4/IPv6 CIDRs, supported protocol and port range |
| `azure-nsg-003` | One exact subnet-to-NSG resource association with both declarations present |
| `azure-nsg-005` | Standalone `azurerm_network_security_rule`: literal Internet/wildcard or IP prefixes, TCP/UDP/all and explicit port ranges |
| `azure-nsg-006` | Standalone outbound Allow: explicit all-protocol, all-port egress to Internet/wildcard or IPv4/IPv6 /0 |

These are not assertions of effective permissions or live resources.
Unknown expressions, unsupported checks (including inline security group
rules in configuration JSON), provider defaults, unlinked or absent resources,
other Azure-specific checks and account-wide controls are **SKIP**, not PASS.
No Terraform evaluation, resource-instance expansion or module resolution
occurs; source JSON with modules, count, or for_each is rejected. Direct
JSON files and root directories of `.tf.json` files are supported; mixed
HCL/JSON and nested JSON directories require an evaluated plan/state instead.
Do not commit real configuration or state containing confidential data.

Static scans with no recognized resources for the selected cloud return
exit 2 and no report. The CLI's `--fail-on` gate returns exit 2 for source JSON
when no conclusive source checks remain after filtering, rather than clearing
the gate with all skipped results. A zero failure count is not certification
or a full compliance result; inspect skip counts even when checks pass.
Both modern standalone rule types are also recognized in HCL and
evaluated plan/state. In these modes, the inline egress check returns SKIP
when inline egress evidence is absent; an explicit unrelated legacy
egress declaration does not count as an ingress PASS. The new standalone
reviews are declaration-scoped, not live connectivity checks.

### Modern ingress: intentionally mixed synthetic scenario

The modern AWS provider resource uses `ip_protocol`, `cidr_ipv4` or
`cidr_ipv6` instead of the legacy rule's protocol and CIDR-list fields.
See the [Terraform provider resource reference](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/vpc_security_group_ingress_rule).

```bash
asde8 scan --cloud aws --rule aws-sg-003 --input examples/aws/modern-ingress --format json --fail-on high
```

This intentionally non-compliant, offline fixture contains five ingress
declarations: two FAIL (IPv4 public SSH and IPv6 all protocols), two PASS
(public HTTPS and documentation-range restricted SSH), and one SKIP (variable
CIDR). The exit code is 1. Do not deploy the scenario. A result only tests
internet-wide `/0` exposure of the project's listed sensitive TCP/UDP ports
or all protocols; a narrower CIDR is not necessarily trusted. Prefix lists,
security-group references, unknown/invalid fields and unsupported protocols
are SKIP. This check does not resolve routing, security-group membership,
other rules, actual access, or business authorization. It is partial evidence
for ISM-1182, not a claim of Essential Eight maturity or ISM compliance.

### Modern egress: intentionally mixed synthetic scenario

The [modern egress Terraform resource](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/vpc_security_group_egress_rule)
uses a single destination (`cidr_ipv4`, `cidr_ipv6`, prefix list or a
referenced security group) and `ip_protocol`. The new check identifies
explicit IPv4/IPv6 internet-wide destinations with all protocols,
including equivalent legacy egress declarations. For the modern
all-protocol rule, the port bounds must be omitted. TCP/UDP port bounds
must otherwise be literal and valid. The policy does not assess all
traffic that business applications need.

```bash
asde8 scan --cloud aws --rule aws-sg-002 --input examples/aws/modern-egress --format json --fail-on medium
```

The fixture contains five explicit egress rules: two FAIL (all protocols to
IPv4/IPv6 `/0`), two PASS (HTTPS alone to IPv4 `/0`, and all protocols
to a documentation-range destination), one SKIP (variable destination).
The security group itself is an additional SKIP because its inline egress
and defaults are not evaluated. Exit code 1 indicates medium-or-higher
findings. An all-SKIP source review exits 2 with the gate enabled.
Do not deploy the intentionally unsafe fixture.

PASS means only that this literal declaration does not match the
all-protocol-to-`/0` risk pattern. A set of narrower prefixes or multiple
rules can still collectively permit broad outbound traffic.
Prefix-list contents, security-group membership, default rules, routing,
other attached groups, DNS-specific behavior, and actual required
destinations remain outside this review. Consult
[AWS outbound traffic guidance](https://docs.aws.amazon.com/prescriptive-guidance/latest/secure-outbound-network-traffic/restricting-outbound-traffic.html)
to determine appropriate destination/port allow lists. This provides
limited ISM-1182 evidence, not Essential Eight maturity, live security
assurance or complete ISM compliance.

### Azure standalone NSG ingress: intentionally mixed synthetic scenario

AzureRM supports [`azurerm_network_security_rule`](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/network_security_rule)
separately from inline `security_rule` blocks. `azure-nsg-005` reviews the
standalone declarations in HCL, `.tf.json`, and evaluated plan/state JSON.
It detects inbound Allow rules from `Internet`, `*`, IPv4 `/0`, or IPv6
`/0` covering the project's listed sensitive TCP/UDP destination ports.
Wildcard destination ports are included, even if the destination address
is narrower than `*`. Valid singular and plural literal port/address fields
are supported, along with explicit source port ranges. Service tags other
than the literal `Internet` tag, application security group membership,
unknown expressions, unsupported protocols, and invalid/ambiguous values
are SKIP. Deny and outbound rules are outside the inbound check.

```bash
asde8 scan --cloud azure --rule azure-nsg-005 --input examples/azure/standalone-ingress --format json --fail-on high
```

The offline fixture yields two FAIL (Internet SSH and IPv6 wildcard
ports), two PASS (public HTTPS and restricted management CIDRs), and two
SKIP (variable prefix and Deny). The expected exit code is 1. **Do not
deploy this deliberately unsafe sample.** An inline NSG check without
inline evidence will return SKIP instead of passing a group blindly.

A standalone PASS only means its literal rule lacks the tested exposure
pattern. The check does not evaluate priority/shadowing, actual NSG
attachment, effective routes, service-tag expansion, other network
policies, or business requirements. See Microsoft's
[NSG overview](https://learn.microsoft.com/en-us/azure/virtual-network/network-security-groups-overview)
and the [December 2026 ISM networking guidance](https://www.cyber.gov.au/ism/2026-12/guidelines-for-networking).
It provides partial ISM-1182 evidence, not Essential Eight maturity,
effective reachability or full cloud compliance. No live Azure access or
Terraform apply is required.

### Azure standalone NSG egress: synthetic offline review

`azure-nsg-006` reviews explicit standalone outbound Allow declarations in
HCL, source JSON and evaluated plan/state. A FAIL requires protocol `*`,
all source and destination ports (including a complete union of literal port
ranges), and an internet-wide destination (`Internet`, `*`, IPv4 or IPv6
/0). A PASS means only that the individual literal declaration does not
match this pattern. Restricted destinations or ports may still be excessive
for the business need. Deny and inbound declarations, unresolved expressions,
unsupported service tags/ASGs, or invalid values are SKIP.

```bash
asde8 scan --cloud azure --rule azure-nsg-006 --input examples/azure/standalone-egress --format json --fail-on medium
```

Expected offline results: 2 FAIL, 2 PASS, 2 SKIP, zero errors; exit 1.
Do not deploy the intentionally unsafe fixture. The check does not assess
inline NSG rules, Azure's default AllowInternetOutBound rule, combined
declarations, rule priority, effective connectivity, routes, attachment or
business authorization. Azure implicitly permits internet outbound traffic
unless overridden by suitable controls, so a PASS here is **not** evidence of
egress restriction in production. See [Microsoft NSG filtering](https://learn.microsoft.com/en-us/azure/virtual-network/network-security-group-how-it-works),
[AzureRM resource schema](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/network_security_rule)
and [December 2026 ISM networking guidance](https://www.cyber.gov.au/ism/2026-12/guidelines-for-networking).
The rule provides partial ISM-1182 declaration evidence only, not an
Essential Eight maturity or full ISM assessment.


### Azure subnet-to-NSG association evidence

`azure-nsg-003` checks standalone subnet-to-NSG links without guessing from
resource names. In Terraform source JSON it requires exact symbolic ID
references to both supplied declarations. In supported HCL it accepts exact
resource ID references, and in evaluated plan/state it also matches complete,
case-insensitive Azure resource IDs. Missing, unresolved, external, duplicate
or unexpanded associations are SKIP, not evidence of a missing or configured
live association. Azure's reserved `GatewaySubnet` is SKIP because NSGs are
unsupported there.

```bash
asde8 scan --cloud azure --rule azure-nsg-003 --input examples/azure/subnet-associations --format json --fail-on medium
```

The deliberately mixed synthetic fixture yields one PASS (explicit workload
association) and four SKIP (absent link, GatewaySubnet, unknown external
target, duplicate declarations). It must not be deployed. Exit 0 only reflects
a conclusive declaration check, not a complete segmentation assessment.
Review all skips before approving infrastructure.

This revision changes the former absence-as-FAIL behavior to SKIP because a
partial Terraform input cannot establish that an association is absent from
Azure. Standalone subnet and association resources only are supported; inline
subnets, provider-level defaults, effective NSG rules, external state,
routing and cloud service-specific controls remain outside scope. It is a
static-only rule; the current live provider does not supply subnet link
evidence. See [AzureRM association resource](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/subnet_network_security_group_association),
[Azure VPN gateway subnet guidance](https://learn.microsoft.com/en-us/azure/vpn-gateway/vpn-gateway-howto-vnet-vnet-resource-manager-portal)
and [December 2026 ISM networking guidance](https://www.cyber.gov.au/ism/2026-12/guidelines-for-networking).
The result is partial ISM-1181 evidence, not Essential Eight maturity or
proof that workloads have been segmented according to their criticality.
