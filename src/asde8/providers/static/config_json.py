"""Parse a narrow, unevaluated Terraform configuration JSON subset.

Do not treat source declarations as planned or deployed resources. No variable,
module, expression, provider-default or instance expansion is performed.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List

from .. import cloud_from_type
from ...models import Resource

_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*")


def load_config_json(data: Dict[str, Any]) -> List[Resource]:
    allowed = {"terraform", "provider", "resource", "data", "output", "variable", "locals", "module", "check", "import", "moved", "removed"}
    if set(data) - allowed:
        raise ValueError("Unrecognized Terraform configuration JSON root block")
    if data.get("module"):
        raise ValueError("Terraform configuration JSON modules require an evaluated plan/state")
    blocks = data.get("resource")
    if not isinstance(blocks, dict):
        raise ValueError("Terraform configuration JSON resource must be an object")
    resources = []
    for kind, group in blocks.items():
        if not _IDENTIFIER.fullmatch(kind) or not isinstance(group, dict):
            raise ValueError("Invalid Terraform configuration resource type")
        for name, attrs in group.items():
            if not _IDENTIFIER.fullmatch(name) or not isinstance(attrs, dict):
                raise ValueError("Invalid Terraform configuration resource declaration")
            if "count" in attrs or "for_each" in attrs or "dynamic" in attrs:
                raise ValueError("Terraform configuration JSON instance expansion requires a plan/state")
            resources.append(Resource(cloud=cloud_from_type(kind), type=kind,
                                      name=name, address=f"{kind}.{name}",
                                      attributes=attrs, source_format="terraform_config_json"))
    return resources
