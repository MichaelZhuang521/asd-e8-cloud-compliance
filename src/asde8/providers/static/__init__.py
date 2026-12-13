"""Static providers: parse Terraform plan/state JSON and ``.tf`` HCL files."""

from .loader import load_static

__all__ = ["load_static"]

