# asd-e8-cloud-compliance

Automated compliance checks for **AWS** and **Azure** against the
[ASD **Essential Eight**](https://www.cyber.gov.au/resources-business-and-government/essential-cyber-security/essential-eight)
and the [ACSC **Information Security Manual (ISM)**](https://www.cyber.gov.au/resources-business-and-government/essential-cyber-security/ism)
cloud controls.

[![CI](https://github.com/MichaelZhuang521/asd-e8-cloud-compliance/actions/workflows/ci.yml/badge.svg)](https://github.com/MichaelZhuang521/asd-e8-cloud-compliance/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/)

`asde8` scans infrastructure-as-code (Terraform plan/state JSON and `.tf`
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

- **Two engines, one rule set.** The same rules run unchanged against
  Terraform artifacts (static) or a live cloud account (live), because both
  providers emit a normalised `Resource` model.
- **Zero-dependency static scanning.** The static engine and HCL parser use
  only the Python standard library.
- **27 built-in rules** (15 AWS + 12 Azure) across networking, storage,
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
| Network segmentation | VPC flow logs (`aws-vpc-001`) | Subnet → NSG association (`azure-nsg-003`) |
| Security groups / NSGs | open ingress & egress (`aws-sg-001..003`) | sensitive ports, allow-all, flow logs (`azure-nsg-001..004`) |
| Storage | S3 encryption, public access block, versioning | TLS 1.2, public blob access, HTTPS-only |
| Identity | wildcard-admin policies, MFA, root account | conditional-access MFA |
| Encryption at rest | RDS encryption, S3 encryption | Key Vault purge protection |
| TLS | HTTPS/TLS listener policies | storage & SQL TLS 1.2 |
| Logging | CloudTrail multi-region + validation | NSG flow logs |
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
                     │ (27 rules)        │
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
├── rules/            # 27 rules (aws/ + azure/)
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

