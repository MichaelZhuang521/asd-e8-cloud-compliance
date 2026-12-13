"""Entry point for the static engine: load a file or directory of Terraform."""

from __future__ import annotations

import json
from pathlib import Path
from typing import List

from ...models import Resource
from ...engine.scanner import ScanError
from .hcl import parse_hcl
from .terraform_json import load_terraform_json


def _load_text(text: str, source: str) -> List[Resource]:
    stripped = text.lstrip()
    if stripped.startswith("{"):
        try:
            return load_terraform_json(text)
        except ValueError as exc:
            raise ScanError(f"could not parse {source}: {exc}") from exc
    return parse_hcl(text)


def load_static(path: str) -> List[Resource]:
    """Load Resources from a ``.tf`` file, a plan/state JSON file, or a directory."""

    p = Path(path)
    if p.is_dir():
        resources: List[Resource] = []
        for tf in sorted(p.rglob("*.tf")):
            if tf.name.endswith(".tf.json"):
                continue
            resources.extend(parse_hcl(tf.read_text(encoding="utf-8", errors="replace")))
        return resources
    if not p.is_file():
        raise ScanError(f"input path does not exist: {path}")
    text = p.read_text(encoding="utf-8", errors="replace")
    return _load_text(text, str(p))

