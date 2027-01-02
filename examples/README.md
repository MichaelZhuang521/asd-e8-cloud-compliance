# Examples

Each directory contains a small Terraform configuration that either **passes**
or **fails** the built-in checks.  They exist to demonstrate the scanner and
to serve as fixtures for the test suite.

## Scan an example

```bash
# AWS - should report zero failures
asde8 scan --engine static --cloud aws --input examples/aws/compliant

# AWS - should report multiple failures
asde8 scan --engine static --cloud aws --input examples/aws/non-compliant

# Azure - should report zero failures
asde8 scan --engine static --cloud azure --input examples/azure/compliant

# Azure - should report multiple failures
asde8 scan --engine static --cloud azure --input examples/azure/non-compliant
```

You can also feed a Terraform plan or state JSON file:

```bash
terraform plan -out=tfplan
terraform show -json tfplan > plan.json
asde8 scan --engine static --input plan.json
```


## Standalone Azure NSG source fixture

```bash
asde8 scan --cloud azure --rule azure-nsg-005 --input examples/azure/standalone-ingress --format json --fail-on high
```

This is an offline, mixed synthetic fixture (2 PASS, 2 FAIL, 2 SKIP; exit 1).
It tests standalone rules, IPv4/IPv6 and the `Internet` source tag, port
ranges, unknown source expressions and explicit Deny. Never deploy it.

## Standalone Azure NSG egress fixture

```bash
asde8 scan --cloud azure --rule azure-nsg-006 --input examples/azure/standalone-egress --format json --fail-on medium
```

Mixed synthetic declaration evidence: 2 PASS, 2 FAIL, 2 SKIP (exit 1).
Includes Internet service tag, IPv6 /0, restricted destinations/ports,
unknown expression and explicit Deny. Never deploy it.


## Azure subnet association fixture

```bash
asde8 scan --cloud azure --rule azure-nsg-003 --input examples/azure/subnet-associations --format json --fail-on medium
```

One exact workload association (PASS), four SKIP: missing association,
GatewaySubnet, external target and duplicate declarations. Offline synthetic
review only; never deploy this intentionally mixed fixture.

## VPC flow-log evidence fixture

```bash
asde8 scan --cloud aws --rule aws-vpc-001 --input examples/aws/vpc-flow-log-evidence --format json --fail-on medium
```

Four synthetic VPCs: exact ALL (PASS), REJECT-only (FAIL), unresolved
traffic type (SKIP), and no exact linked declaration (SKIP). Expected exit 1.
This fixture is deliberately incomplete source evidence; never deploy it.
