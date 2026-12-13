"""Rule registry with filtering helpers."""

from __future__ import annotations

from typing import Dict, Iterable, List, Optional

from .base import Rule


class RuleRegistry:
    """Collects rules and selects them by cloud / engine / id."""

    def __init__(self, rules: Optional[Iterable[Rule]] = None):
        self._rules: List[Rule] = []
        self._by_id: Dict[str, Rule] = {}
        for rule in rules or []:
            self.register(rule)

    def register(self, rule: Rule) -> None:
        self._rules.append(rule)
        self._by_id[rule.metadata.rule_id] = rule

    def all(self) -> List[Rule]:
        return list(self._rules)

    def get(self, rule_id: str) -> Optional[Rule]:
        return self._by_id.get(rule_id)

    def select(
        self,
        *,
        cloud: Optional[str] = None,
        engine: Optional[str] = None,
        rule_ids: Optional[Iterable[str]] = None,
        skip_ids: Optional[Iterable[str]] = None,
    ) -> List[Rule]:
        """Return rules matching the given filters (all filters are ANDed)."""

        include = set(rule_ids) if rule_ids is not None else None
        exclude = set(skip_ids or [])
        selected: List[Rule] = []
        for rule in self._rules:
            rid = rule.metadata.rule_id
            if include is not None and rid not in include:
                continue
            if rid in exclude:
                continue
            if cloud is not None and rule.metadata.cloud not in (cloud, "all", "*"):
                continue
            if engine is not None and engine not in rule.metadata.engines:
                continue
            selected.append(rule)
        return selected

