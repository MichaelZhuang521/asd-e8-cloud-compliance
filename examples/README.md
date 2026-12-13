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

