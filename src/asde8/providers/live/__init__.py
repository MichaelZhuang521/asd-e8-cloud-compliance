"""Live providers: query real AWS / Azure accounts."""

from __future__ import annotations

from typing import List

from ...engine.scanner import ScanError
from ...models import Resource


def load_live(cloud: str, **kwargs) -> List[Resource]:
    """Dispatch to the correct live provider."""

    if cloud == "aws":
        from .aws import load_aws

        return load_aws(**kwargs)
    if cloud == "azure":
        from .azure import load_azure

        return load_azure(**kwargs)
    raise ScanError(f"unsupported cloud for live scanning: {cloud}")

