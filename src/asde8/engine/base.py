"""Rule base class and evaluation context."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional

from ..models import Finding, Resource, RuleMetadata, Status


class RuleContext:
    """The set of normalised resources made available to every rule."""

    def __init__(self, resources: Optional[List[Resource]] = None):
        self._resources: List[Resource] = list(resources or [])

    @property
    def resources(self) -> List[Resource]:
        return list(self._resources)

    def by_type(self, resource_type: str) -> List[Resource]:
        """Return all resources of a single Terraform/vendor type."""

        return [r for r in self._resources if r.type == resource_type]

    def by_cloud(self, cloud: str) -> List[Resource]:
        return [r for r in self._resources if r.cloud == cloud]

    def __len__(self) -> int:
        return len(self._resources)


class Rule(ABC):
    """Base class for a compliance rule.

    Subclasses set :attr:`metadata` and implement :meth:`evaluate`.  A rule
    body should only read normalised :class:`~asde8.models.Resource`
    attributes, which keeps it reusable across the static (Terraform) and
    live (cloud API) engines.
    """

    metadata: RuleMetadata

    @abstractmethod
    def evaluate(self, ctx: RuleContext) -> List[Finding]:
        """Evaluate the rule and return zero or more findings."""

    # -- finding helpers -------------------------------------------------

    def _finding(
        self,
        status: Status,
        resource: Resource,
        message: str,
        evidence: Optional[Dict[str, Any]] = None,
    ) -> Finding:
        return Finding(
            rule_id=self.metadata.rule_id,
            title=self.metadata.title,
            severity=self.metadata.severity,
            status=status,
            cloud=resource.cloud,
            resource_type=resource.type,
            resource_address=resource.address,
            message=message,
            frameworks=list(self.metadata.frameworks),
            remediation=self.metadata.remediation,
            evidence=dict(evidence or {}),
        )

    def fail(self, resource: Resource, message: str, **evidence: Any) -> Finding:
        return self._finding(Status.FAIL, resource, message, evidence)

    def passed(self, resource: Resource, message: str = "") -> Finding:
        return self._finding(Status.PASS, resource, message)

    def skip(self, resource: Resource, message: str) -> Finding:
        return self._finding(Status.SKIP, resource, message)

    def error(self, resource: Resource, message: str) -> Finding:
        return self._finding(Status.ERROR, resource, message)

