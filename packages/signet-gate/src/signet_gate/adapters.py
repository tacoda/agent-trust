"""Protocols and small default adapters for the gate.

The gate does not import the evidence, connect, or policy products. It accepts
objects that satisfy these protocols.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    reason: str = "policy_denied"
    obligations: dict[str, Any] = field(default_factory=dict)


class PolicyAdapter(Protocol):
    def evaluate(self, context: Mapping[str, Any]) -> PolicyDecision: ...


class AllowAllPolicy:
    """A default policy adapter that allows every action."""

    def evaluate(self, context: Mapping[str, Any]) -> PolicyDecision:
        return PolicyDecision(allowed=True)


class ObjectStateClient(Protocol):
    def check(self, object_ref: str, *, now: int) -> dict[str, Any]: ...


class EvidenceSink(Protocol):
    def append(self, envelope: Mapping[str, Any], *, now: int) -> Any: ...


class MemoryEvidence:
    """An in-memory evidence sink for tests and the local demo."""

    def __init__(self) -> None:
        self.entries: list[dict[str, Any]] = []

    def append(self, envelope: Mapping[str, Any], *, now: int) -> dict[str, Any]:
        stored = dict(envelope)
        self.entries.append(stored)
        return stored
