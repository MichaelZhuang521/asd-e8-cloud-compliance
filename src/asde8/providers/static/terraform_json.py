"""Parse ``terraform show -json`` plan/state output into Resources."""

from __future__ import annotations

import json
from typing import Any, Dict, List, Set

from .. import cloud_from_type
from ...models import Resource


def _walk_module(module: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Yield managed resources from a module and its child modules."""

    out: List[Dict[str, Any]] = []
    for res in module.get("resources") or []:
        if res.get("mode") != "managed":
            continue
        out.append(res)
    for child in module.get("child_modules") or []:
        out.extend(_walk_module(child))
    return out


def load_terraform_json(text: str) -> List[Resource]:
    """Parse a Terraform plan/state JSON document."""

    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"input is not valid JSON: {exc}") from exc

    resources: List[Resource] = []
    seen: Set[str] = set()

    def _append(res: Dict[str, Any]) -> None:
        rtype = res.get("type") or ""
        address = res.get("address") or f"{rtype}.{res.get('name')}"
        if address in seen:
            return
        seen.add(address)
        resources.append(
            Resource(
                cloud=cloud_from_type(rtype),
                type=rtype,
                name=res.get("name", ""),
                address=address,
                attributes=res.get("values") or {},
            )
        )

    for container in (data.get("values"), data.get("planned_values")):
        if not isinstance(container, dict):
            continue
        root = container.get("root_module")
        if isinstance(root, dict):
            for res in _walk_module(root):
                _append(res)

    # Fallback: a plan without planned_values still has resource_changes.
    for rc in data.get("resource_changes") or []:
        if rc.get("mode") != "managed":
            continue
        change = rc.get("change") or {}
        after = change.get("after")
        if after is None:
            continue
        rtype = rc.get("type") or ""
        address = rc.get("address") or f"{rtype}.{rc.get('name')}"
        if address in seen:
            continue
        seen.add(address)
        resources.append(
            Resource(
                cloud=cloud_from_type(rtype),
                type=rtype,
                name=rc.get("name", ""),
                address=address,
                attributes=after,
            )
        )

    return resources

