"""Shared helpers used by rule bodies."""

from __future__ import annotations

from typing import Any, Iterable, List, Tuple

from ..models import Resource


#: Ports that should never be reachable from the open internet.
SENSITIVE_PORTS = {
    20, 21, 22, 23, 25, 3389, 1433, 1521, 3306, 5432, 6379, 9200, 9300,
    11211, 27017, 27018, 5000, 7001, 7002, 8080, 8443, 8888,
}


def as_list(value: Any) -> List[Any]:
    """Wrap a scalar in a list, leaving lists untouched."""

    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def is_open_cidr(cidr: Any) -> bool:
    """True for any value that means 'the whole internet'."""

    if not isinstance(cidr, str):
        return False
    return cidr.strip().lower() in (
        "0.0.0.0/0",
        "::/0",
        "0.0.0.0",
        "::",
        "*",
        "any",
        "internet",
    )


def synthetic_resource(cloud: str, resource_type: str) -> Resource:
    """A placeholder Resource used for 'resource is absent' findings."""

    return Resource(
        cloud=cloud,
        type=resource_type,
        name="(none)",
        address=f"{resource_type}.(none)",
    )


def ref_matches(value: Any, resource: Resource, attrs: Tuple[str, ...] = ("id",)) -> bool:
    """Loose reference matching between a Terraform reference/value and a resource."""

    if value is None or not isinstance(value, str):
        return False
    if value == resource.address or value == resource.name:
        return True
    for attr in attrs:
        if value == resource.attributes.get(attr):
            return True
        if value.endswith(f".{resource.name}.{attr}"):
            return True
    return value.endswith(f".{resource.name}")


def to_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def protocol_is_all(protocol: Any) -> bool:
    return str(protocol).lower() in ("-1", "all", "*", "any")


def expand_port_spec(spec: str) -> set[int]:
    """Expand an Azure-style port spec ('*', '22', '1000-2000', '22,3389')."""

    ports: set[int] = set()
    for part in str(spec).split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, _, hi = part.partition("-")
            try:
                ports.update(range(int(lo), int(hi) + 1))
            except ValueError:
                continue
        else:
            try:
                ports.add(int(part))
            except ValueError:
                continue
    return ports


def intersects_sensitive(ports: Iterable[int]) -> bool:
    return bool(set(ports) & SENSITIVE_PORTS)

