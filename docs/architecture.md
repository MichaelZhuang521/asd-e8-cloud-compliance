# Architecture

## Overview

The project is organised around a single normalised data model so that the
same rules work against Terraform artifacts and live cloud accounts.

1. **Providers** turn an input into a list of `Resource` objects.
   - `providers/static` parses `.tf` HCL (a dependency-free parser) and
     `terraform show -json` plan/state output.
   - `providers/live` queries AWS (boto3) or Azure (azure-mgmt-*).
2. **Rules** (`rules/`) read `Resource.attributes` and emit `Finding` objects.
   A rule body never knows which engine produced the resources.
3. **Scanner** (`engine/scanner.py`) selects rules by cloud/engine/id, runs
   them, and summarises the findings.
4. **Reporters** (`reporting/`) render console, JSON, SARIF or Markdown.

## Data model

```python
@dataclass
class Resource:
    cloud: str        # "aws" | "azure"
    type: str         # "aws_security_group" | "azurerm_storage_account" ...
    name: str
    address: str      # Terraform address or cloud resource id
    attributes: dict  # normalised, Terraform-shaped attribute map

@dataclass
class Finding:
    rule_id: str
    severity: Severity
    status: Status       # pass | fail | skip | error
    resource_address: str
    frameworks: list     # E8 strategy + ISM control references
    message: str
    remediation: str
    evidence: dict
```

The normalised attribute shape follows Terraform's resource schema (for
example, an `aws_security_group` exposes `ingress`/`egress` as lists of
`{protocol, from_port, to_port, cidr_blocks, ...}`).  The live providers map
SDK responses onto the same shape.

## Adding a rule

1. Create a module under `rules/aws/` or `rules/azure/`.
2. Subclass `Rule`, set `metadata`, and implement `evaluate`:

```python
from ...engine.base import Rule
from ...framework import ism, refs
from ...models import RuleMetadata, Severity

class MyRule(Rule):
    metadata = RuleMetadata(
        rule_id="aws-my-001",
        title="...",
        description="...",
        severity=Severity.HIGH,
        cloud="aws",
        resource_types=["aws_..."],
        frameworks=refs(ism("ism-1182")),
        remediation="...",
    )

    def evaluate(self, ctx):
        findings = []
        for resource in ctx.by_type("aws_..."):
            if resource.attributes.get("bad_thing") is True:
                findings.append(self.fail(resource, "bad thing detected"))
            else:
                findings.append(self.passed(resource))
        return findings
```

3. Import the class in `rules/__init__.py` and add it to `ALL_RULE_CLASSES`.
4. Add a fixture under `examples/` and a test under `tests/`.

## Static HCL parser limitations

The built-in HCL parser handles `resource` blocks, nested blocks, attributes,
strings, heredocs, lists, maps, and function-call/reference expressions (kept
opaque).  It does **not** evaluate expressions.  For full fidelity, use
`terraform show -json` and scan the resulting JSON.

