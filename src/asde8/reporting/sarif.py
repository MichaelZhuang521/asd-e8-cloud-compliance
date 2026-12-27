"""SARIF 2.1.0 report."""

from __future__ import annotations

import json
from typing import List

from .. import __version__
from ..models import Finding, Status


_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


def render_sarif(summary: ScanSummary, findings: List[Finding]) -> str:
    results = []
    for f in findings:
        if f.status not in (Status.FAIL, Status.ERROR):
            continue
        results.append(
            {
                "ruleId": f.rule_id,
                "level": _LEVEL.get(f.severity.value, "note"),
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.resource_address},
                        }
                    }
                ],
                "properties": {
                    "title": f.title,
                    "severity": f.severity.value,
                    "cloud": f.cloud,
                    "resourceType": f.resource_type,
                    "frameworks": [str(fr) for fr in f.frameworks],
                    "remediation": f.remediation,
                    "evidence": f.evidence,
                },
            }
        )
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "asd-e8-cloud-compliance",
                        "version": __version__,
                        "informationUri": "https://github.com/MichaelZhuang521/asd-e8-cloud-compliance",
                    }
                },
                "results": results,
                **({"properties": {"inputFormat": summary.input_format, "summary": summary.to_dict()}}
                   if summary.input_format else {}),
            }
        ],
    }
    return json.dumps(doc, indent=2)

