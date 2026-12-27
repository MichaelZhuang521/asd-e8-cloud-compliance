"""Core data models shared by the whole project.

The whole architecture is built around a small number of plain data classes.
Both the static (Terraform) providers and the live (cloud API) providers emit
normalised :class:`Resource` objects, and rules consume those resources and
emit :class:`Finding` objects.  Keeping the rule layer engine-agnostic is what
lets a single rule body run unchanged against Terraform state, a Terraform
plan, or a live cloud account.
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Any, Dict, List, Optional


class Severity(Enum):
    """Finding severity, ordered from most to least severe."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Status(Enum):
    """Outcome of a single rule evaluation against a single resource."""

    PASS = "pass"
    FAIL = "fail"
    SKIP = "skip"
    ERROR = "error"


class Engine(Enum):
    """Where a rule can be meaningfully evaluated."""

    STATIC = "static"
    LIVE = "live"


_SEVERITY_RANK = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


def severity_rank(severity: Severity) -> int:
    return _SEVERITY_RANK[severity]


@dataclass(frozen=True)
class FrameworkRef:
    """A reference to one control in an ASD framework.

    ``source`` is ``"essential-eight"`` or ``"ism"``.  For Essential Eight,
    ``id`` is the strategy number as a string (``"1"``..``"8"``); for the ISM
    it is the official control identifier such as ``"ism-1182"``.
    """

    source: str
    id: str
    title: str

    def __str__(self) -> str:  # pragma: no cover - trivial
        return f"{self.source.upper()}:{self.id}"


@dataclass
class Resource:
    """A normalised cloud resource.

    Providers are responsible for normalising heterogeneous vendor/Terraform
    shapes into a stable ``type`` and a flat-ish ``attributes`` dict.  Rule
    bodies only ever read ``attributes``, so the same rule works for both
    engines.
    """

    cloud: str
    type: str
    name: str
    address: str
    attributes: Dict[str, Any] = field(default_factory=dict)
    source_format: str = ""  # Unevaluated source config is distinct from plan/state.

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class Finding:
    """The result of evaluating one rule against one resource."""

    rule_id: str
    title: str
    severity: Severity
    status: Status
    cloud: str
    resource_type: str
    resource_address: str
    message: str
    frameworks: List[FrameworkRef] = field(default_factory=list)
    remediation: str = ""
    evidence: Dict[str, Any] = field(default_factory=dict)
    engine: str = "static"

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.value
        d["status"] = self.status.value
        d["frameworks"] = [asdict(f) for f in self.frameworks]
        return d


@dataclass
class RuleMetadata:
    """Static, declarative description of a rule."""

    rule_id: str
    title: str
    description: str
    severity: Severity
    cloud: str
    resource_types: List[str]
    frameworks: List[FrameworkRef]
    remediation: str = ""
    maturity_levels: List[int] = field(default_factory=list)
    engines: List[str] = field(default_factory=lambda: ["static", "live"])

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.value
        d["frameworks"] = [asdict(f) for f in self.frameworks]
        return d


@dataclass
class ScanSummary:
    """Aggregate counters over a scan, used by reporters."""

    engine: str
    cloud: str
    rules_evaluated: int = 0
    resources_seen: int = 0
    total: int = 0
    passed: int = 0
    failed: int = 0
    skipped: int = 0
    errored: int = 0
    by_severity: Dict[str, int] = field(default_factory=dict)
    input_format: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

