"""JSON report."""

from __future__ import annotations

import json
from typing import List

from ..models import Finding, ScanSummary


def render_json(summary: ScanSummary, findings: List[Finding]) -> str:
    payload = {
        "summary": summary.to_dict(),
        "findings": [f.to_dict() for f in findings],
    }
    return json.dumps(payload, indent=2)

