"""Entry point for static Terraform source and plan/state scanning."""

from __future__ import annotations

from pathlib import Path
from typing import List

from ...models import Resource
from ...engine.scanner import ScanError
from .hcl import parse_hcl
from .terraform_json import load_terraform_json


def _load_text(text: str, source: str) -> List[Resource]:
    if text.lstrip().startswith("{") or source.endswith(".json"):
        try:
            return load_terraform_json(text)
        except ValueError as exc:
            raise ScanError(f"could not parse {source}: {exc}") from exc
    return parse_hcl(text)


def load_static(path: str) -> List[Resource]:
    """Load source files or evaluated JSON; never silently discard .tf.json."""
    p = Path(path)
    if p.is_dir():
        hcl = sorted(p.rglob("*.tf"))
        configs = sorted(p.rglob("*.tf.json"))
        if hcl and configs:
            raise ScanError("mixed HCL and configuration JSON directory; scan an evaluated plan/state instead")
        if configs and any(f.parent != p for f in configs):
            raise ScanError("nested configuration JSON directories require an evaluated plan/state")
        resources: List[Resource] = []
        for tf in hcl + configs:
            rows = _load_text(tf.read_text(encoding="utf-8"), str(tf))
            if configs and (not rows or any(r.source_format != "terraform_config_json" for r in rows)):
                raise ScanError("expected Terraform source blocks in .tf.json directory")
            resources.extend(rows)
        if configs and len({r.address for r in resources}) != len(resources):
            raise ScanError("duplicate Terraform resource address in configuration JSON directory")
        return resources
    if not p.is_file():
        raise ScanError(f"input path does not exist: {path}")
    return _load_text(p.read_text(encoding="utf-8"), str(p))
