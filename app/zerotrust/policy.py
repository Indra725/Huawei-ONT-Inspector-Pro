"""Deny-by-default policy engine.

Z1: no matching allow rule means deny. Z2: a matching deny rule outranks
every allow rule and is evaluated before any capability prerequisite, so a
deny is never conditional on the capability it withholds.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from .errors import ValidationError

if TYPE_CHECKING:
    from .identity import Principal


@dataclass(frozen=True)
class Resource:
    type: str
    id: str
    owner: str = ""


@dataclass(frozen=True)
class Rule:
    name: str
    capability: str
    action: str
    resource_type: str
    effect: str = "allow"
    require_owner: bool = False

    def __post_init__(self) -> None:
        if self.effect not in ("allow", "deny"):
            raise ValidationError(f"unknown rule effect {self.effect!r}")
        # Local import avoids a cycle: tokens validates capabilities (Z6).
        from .tokens import validate_capability

        validate_capability(self.capability)


@dataclass(frozen=True)
class PolicyRequest:
    principal: "Principal"
    action: str
    resource: Resource | None = None
    context: dict[str, object] = field(default_factory=dict)


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str
    rule: str | None = None


class PolicyEngine:
    def __init__(self, rules: list[Rule] | tuple[Rule, ...] = ()) -> None:
        self._rules = tuple(rules)

    @property
    def rules(self) -> tuple[Rule, ...]:
        return self._rules

    def evaluate(self, request: PolicyRequest) -> Decision:
        try:
            return self._evaluate(request)
        except Exception as exc:  # noqa: BLE001 - Z1: internal error is a deny
            return Decision(False, f"deny: policy error: {exc}", None)

    def _evaluate(self, request: PolicyRequest) -> Decision:
        principal = request.principal
        if principal is None or not principal.subject:
            return Decision(False, "deny: no principal", None)
        if principal.expires_at and time.time() >= principal.expires_at:
            return Decision(False, "deny: principal expired", None)

        resource_type = request.resource.type if request.resource else ""
        owner = request.resource.owner if request.resource else ""

        def matches(rule: Rule) -> bool:
            if rule.action != request.action:
                return False
            if rule.resource_type != resource_type:
                return False
            if rule.require_owner and owner != principal.subject:
                return False
            return True

        # Z2: deny first, before any capability check.
        for rule in self._rules:
            if rule.effect == "deny" and matches(rule):
                return Decision(
                    False, f"deny: rule {rule.name!r} denies this request", rule.name
                )

        for rule in self._rules:
            if rule.effect != "allow" or not matches(rule):
                continue
            if rule.capability not in principal.capabilities:
                continue
            return Decision(True, f"allow: rule {rule.name!r} permits", rule.name)

        return Decision(False, "deny: no matching allow rule", None)


__all__ = ["Decision", "PolicyEngine", "PolicyRequest", "Resource", "Rule"]
