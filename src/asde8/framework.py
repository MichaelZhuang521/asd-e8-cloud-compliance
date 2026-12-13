"""ASD framework definitions used by the rules.

Every check is anchored to at least one reference in an ASD framework:

* the **Essential Eight** strategies (ACSC), numbered 1-8, and
* the **Information Security Manual (ISM)** controls (ACSC).

The ISM control identifiers below are taken from the ACSC ISM OSCAL catalog
and from Microsoft's "Australian Government ISM PROTECTED" Azure Policy
regulatory-compliance mapping.  The ACSC periodically renumbers controls, so
verify identifiers against the current ISM before relying on them in a formal
assessment.  Sources:

* https://www.cyber.gov.au/resources-business-and-government/essential-cyber-security/essential-eight
* https://www.cyber.gov.au/resources-business-and-government/essential-cyber-security/ism
* https://learn.microsoft.com/azure/governance/policy/samples/australia-ism
"""

from __future__ import annotations

from typing import List

from .models import FrameworkRef


#: Essential Eight mitigation strategies, in their canonical order.
E8_STRATEGIES = {
    "1": "Application control",
    "2": "Patch applications",
    "3": "Configure Microsoft Office macro settings",
    "4": "User application hardening",
    "5": "Restrict administrative privileges",
    "6": "Patch operating systems",
    "7": "Multi-factor authentication",
    "8": "Regular backups",
}


#: ISM controls referenced by this project (cloud/network/system hardening).
ISM_CONTROLS = {
    "ism-0119": "Regular backups - retention and restoration",
    "ism-0520": "Network access controls",
    "ism-1080": "Encrypting data at rest",
    "ism-1139": "Use of Transport Layer Security",
    "ism-1181": "Network segmentation and segregation",
    "ism-1182": "Network access controls within and between segments",
    "ism-1401": "Multi-factor authentication",
    "ism-1405": "Centralised event logging",
}


def e8(number: int) -> FrameworkRef:
    """Build an Essential Eight reference from a strategy number (1-8)."""

    key = str(number)
    if key not in E8_STRATEGIES:
        raise ValueError(f"Unknown Essential Eight strategy: {number}")
    return FrameworkRef("essential-eight", key, E8_STRATEGIES[key])


def ism(control_id: str) -> FrameworkRef:
    """Build an ISM reference from a control id such as ``ism-1182``."""

    if control_id not in ISM_CONTROLS:
        raise ValueError(f"Unknown ISM control: {control_id}")
    return FrameworkRef("ism", control_id, ISM_CONTROLS[control_id])


def refs(*framework_refs: FrameworkRef) -> List[FrameworkRef]:
    """Convenience helper to group references on a rule."""

    return list(framework_refs)

