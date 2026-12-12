"""Capability scopes with decidable attenuation.

A capability is ``{action, resource}``:

* ``action`` is ``*`` or a dot-separated sequence of lowercase tokens.
* ``resource`` is ``scheme:selector``.
* A selector is a ``/``-separated sequence of literal segments, ``*`` (exactly
  one segment), or ``**`` (zero or more segments, final only).

A scope is a set of capabilities plus integer upper-bound constraints. A child
scope attenuates a parent scope when every child capability is covered by at
least one parent capability and every parent constraint is present in the child
at a value less than or equal to the parent's.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any

from agent_trust.core.errors import ScopeError

ACTION_SEGMENT_RE = re.compile(r"^[a-z][a-z0-9_-]*$")
SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.-]*$")
LITERAL_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._~-]+$")
CONSTRAINT_NAME_RE = re.compile(r"^[a-z][a-z0-9_-]*$")

MAX_ACTION_LENGTH = 256
MAX_SCHEME_LENGTH = 32
MAX_RESOURCE_LENGTH = 2048
MAX_SEGMENTS = 64
MAX_SEGMENT_LENGTH = 128
MAX_CAPABILITIES = 256
MAX_CONSTRAINTS = 32
MAX_CONSTRAINT_VALUE = 2**53 - 1


def validate_action(action: str, *, allow_wildcard: bool = True) -> str:
    """Validate an action string and return it."""

    if not isinstance(action, str) or not action:
        raise ScopeError("action must be a non-empty string")
    if len(action) > MAX_ACTION_LENGTH:
        raise ScopeError(f"action exceeds {MAX_ACTION_LENGTH} characters")
    if action == "*":
        if not allow_wildcard:
            raise ScopeError("a concrete action cannot be '*'")
        return action
    segments = action.split(".")
    if any(not ACTION_SEGMENT_RE.fullmatch(segment) for segment in segments):
        raise ScopeError(f"invalid action: {action!r}")
    return action


def parse_resource(
    resource: str,
    *,
    allow_wildcards: bool = True,
) -> tuple[str, tuple[str, ...]]:
    """Validate a resource and return ``(scheme, selector_segments)``."""

    if not isinstance(resource, str) or not resource:
        raise ScopeError("resource must be a non-empty string")
    if len(resource) > MAX_RESOURCE_LENGTH:
        raise ScopeError(f"resource exceeds {MAX_RESOURCE_LENGTH} characters")
    scheme, separator, selector = resource.partition(":")
    if not separator or not scheme or not selector:
        raise ScopeError("resource must be written as scheme:selector")
    if len(scheme) > MAX_SCHEME_LENGTH or not SCHEME_RE.fullmatch(scheme):
        raise ScopeError(f"invalid resource scheme: {scheme!r}")

    segments = tuple(selector.split("/"))
    if len(segments) > MAX_SEGMENTS:
        raise ScopeError(f"resource has more than {MAX_SEGMENTS} segments")
    for index, segment in enumerate(segments):
        if not segment:
            raise ScopeError("resource contains an empty segment")
        if len(segment) > MAX_SEGMENT_LENGTH:
            raise ScopeError(f"resource segment exceeds {MAX_SEGMENT_LENGTH} characters")
        if segment == "**":
            if not allow_wildcards:
                raise ScopeError("a concrete resource cannot contain wildcards")
            if index != len(segments) - 1:
                raise ScopeError("'**' is only allowed as the final segment")
        elif segment == "*":
            if not allow_wildcards:
                raise ScopeError("a concrete resource cannot contain wildcards")
        elif not LITERAL_SEGMENT_RE.fullmatch(segment):
            raise ScopeError(f"invalid resource segment: {segment!r}")
    return scheme, segments


@dataclass(frozen=True)
class Capability:
    """One action on one resource pattern."""

    action: str
    resource: str

    def __post_init__(self) -> None:
        validate_action(self.action, allow_wildcard=True)
        parse_resource(self.resource, allow_wildcards=True)

    @classmethod
    def parse(cls, text: str) -> Capability:
        """Parse ``action@resource``."""

        if not isinstance(text, str) or text.count("@") != 1:
            raise ScopeError("capability string must be action@resource")
        action, resource = text.split("@", 1)
        return cls(action=action, resource=resource)

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> Capability:
        if not isinstance(value, Mapping) or set(value) != {"action", "resource"}:
            raise ScopeError("capability object must contain exactly action and resource")
        return cls(action=value["action"], resource=value["resource"])

    def to_dict(self) -> dict[str, str]:
        return {"action": self.action, "resource": self.resource}

    def __str__(self) -> str:
        return f"{self.action}@{self.resource}"

    def matches(self, action: str, resource: str) -> bool:
        """Return whether this capability covers a concrete action and resource."""

        return concrete_matches(self, action, resource)


@dataclass(frozen=True)
class Scope:
    """A set of capabilities and integer upper-bound constraints."""

    capabilities: tuple[Capability, ...] = ()
    constraints: dict[str, int] = field(default_factory=dict)

    def __post_init__(self) -> None:
        capabilities: list[Capability] = []
        for value in self.capabilities:
            if isinstance(value, Capability):
                capabilities.append(value)
            elif isinstance(value, Mapping):
                capabilities.append(Capability.from_dict(value))
            elif isinstance(value, str):
                capabilities.append(Capability.parse(value))
            else:
                raise ScopeError(
                    "capability must be a Capability, object, or action@resource string"
                )
        if len(capabilities) > MAX_CAPABILITIES:
            raise ScopeError(f"scope has more than {MAX_CAPABILITIES} capabilities")
        unique = sorted(set(capabilities), key=lambda cap: (cap.action, cap.resource))

        constraints = dict(self.constraints)
        if len(constraints) > MAX_CONSTRAINTS:
            raise ScopeError(f"scope has more than {MAX_CONSTRAINTS} constraints")
        for name, value in constraints.items():
            if not isinstance(name, str) or not CONSTRAINT_NAME_RE.fullmatch(name):
                raise ScopeError(f"invalid constraint name: {name!r}")
            if not isinstance(value, int) or isinstance(value, bool):
                raise ScopeError(f"constraint {name!r} must be an integer")
            if value < 0 or value > MAX_CONSTRAINT_VALUE:
                raise ScopeError(f"constraint {name!r} is outside 0..{MAX_CONSTRAINT_VALUE}")

        object.__setattr__(self, "capabilities", tuple(unique))
        object.__setattr__(
            self,
            "constraints",
            MappingProxyType(dict(sorted(constraints.items()))),
        )

    @classmethod
    def from_dict(cls, value: Mapping[str, Any] | Sequence[Any]) -> Scope:
        if isinstance(value, (list, tuple)):
            return cls(capabilities=tuple(value))
        if not isinstance(value, Mapping):
            raise ScopeError("scope must be an object or a capability list")
        unknown = set(value) - {"capabilities", "constraints"}
        if unknown:
            raise ScopeError(f"unknown scope fields: {sorted(unknown)}")
        return cls(
            capabilities=tuple(value.get("capabilities", ())),
            constraints=dict(value.get("constraints", {})),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "capabilities": [cap.to_dict() for cap in self.capabilities],
            "constraints": dict(self.constraints),
        }

    def covers(self, action: str, resource: str) -> bool:
        """Return whether any capability covers a concrete action and resource."""

        return any(concrete_matches(cap, action, resource) for cap in self.capabilities)

    def is_subset_of(self, parent: Scope) -> bool:
        return subset(self, parent)

    def __bool__(self) -> bool:
        return bool(self.capabilities)


def covers(parent: Capability, child: Capability) -> bool:
    """Return whether every concrete resource matched by ``child`` is matched by ``parent``."""

    if parent.action != "*" and parent.action != child.action:
        return False
    parent_scheme, parent_segments = parse_resource(parent.resource, allow_wildcards=True)
    child_scheme, child_segments = parse_resource(child.resource, allow_wildcards=True)
    if parent_scheme != child_scheme:
        return False
    return _selector_covers(parent_segments, child_segments)


def concrete_matches(capability: Capability, action: str, resource: str) -> bool:
    """Return whether ``capability`` covers a concrete ``action`` and ``resource``."""

    validate_action(action, allow_wildcard=False)
    parse_resource(resource, allow_wildcards=False)
    return covers(capability, Capability(action=action, resource=resource))


def subset(child: Scope, parent: Scope) -> bool:
    """Return whether ``child`` is an attenuation of ``parent``."""

    for capability in child.capabilities:
        if not any(covers(parent_cap, capability) for parent_cap in parent.capabilities):
            return False
    return constraints_subset(child.constraints, parent.constraints)


def constraints_subset(child: Mapping[str, int], parent: Mapping[str, int]) -> bool:
    """Return whether every parent upper bound is present and no larger in ``child``."""

    for name, limit in parent.items():
        if name not in child:
            return False
        if child[name] > limit:
            return False
    return True


def budget_subset(child: Mapping[str, int], parent: Mapping[str, int]) -> bool:
    """Alias for integer budget attenuation."""

    return constraints_subset(child, parent)


def effective(
    signed: Scope,
    registry: Scope | None = None,
    ceiling: Scope | None = None,
) -> Scope:
    """Return the provable intersection of the signed, registry, and ceiling scopes.

    The function is deliberately conservative. It keeps a capability only when
    the layer that defines the base set contains it and every other layer has at
    least one capability that covers it. A registry or ceiling that stores a
    non-canonical split may therefore drop a capability; that is a fail-closed
    result, not a widening.
    """

    if not isinstance(signed, Scope):
        raise ScopeError("signed scope is required")
    base = registry if registry is not None else signed
    layers = [layer for layer in (signed, registry, ceiling) if layer is not None]

    kept = []
    for capability in base.capabilities:
        if all(any(covers(other, capability) for other in layer.capabilities) for layer in layers):
            kept.append(capability)

    constraints: dict[str, int] = {}
    for layer in layers:
        for name, value in layer.constraints.items():
            constraints[name] = min(constraints.get(name, value), value)

    return Scope(capabilities=tuple(kept), constraints=constraints)


def _selector_covers(parent: tuple[str, ...], child: tuple[str, ...]) -> bool:
    parent_has_double = parent[-1] == "**"
    child_has_double = child[-1] == "**"
    parent_prefix = parent[:-1] if parent_has_double else parent
    child_prefix = child[:-1] if child_has_double else child

    if not parent_has_double:
        if child_has_double or len(parent_prefix) != len(child_prefix):
            return False
    else:
        if len(child_prefix) < len(parent_prefix):
            return False

    return all(
        _segment_covers(parent_prefix[index], child_prefix[index])
        for index in range(len(parent_prefix))
    )


def _segment_covers(parent: str, child: str) -> bool:
    if parent == "*":
        return child != "**"
    return parent == child


def parse_scope(value: Mapping[str, Any] | Sequence[Any] | Scope) -> Scope:
    """Coerce a scope-shaped value into a :class:`Scope`."""

    if isinstance(value, Scope):
        return value
    return Scope.from_dict(value)


def parse_capability(value: Capability | Mapping[str, Any] | str) -> Capability:
    """Coerce a capability-shaped value into a :class:`Capability`."""

    if isinstance(value, Capability):
        return value
    if isinstance(value, Mapping):
        return Capability.from_dict(value)
    if isinstance(value, str):
        return Capability.parse(value)
    raise ScopeError("expected a Capability, object, or action@resource string")


def scope_from_capabilities(capabilities: Iterable[Capability | Mapping[str, Any] | str]) -> Scope:
    return Scope(capabilities=tuple(parse_capability(item) for item in capabilities))
