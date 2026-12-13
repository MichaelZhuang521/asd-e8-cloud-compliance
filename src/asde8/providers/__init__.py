"""Providers turn Terraform artifacts or live cloud APIs into Resources."""

from __future__ import annotations


def cloud_from_type(resource_type: str) -> str:
    """Infer the cloud from a Terraform/vendor resource type string."""

    if resource_type.startswith("aws_"):
        return "aws"
    if resource_type.startswith("azurerm_"):
        return "azure"
    return "unknown"

