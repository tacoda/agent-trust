"""Signet gate: one action, one decision, one receipt."""

from __future__ import annotations

from signet_gate.adapters import (
    AllowAllPolicy,
    EvidenceSink,
    MemoryEvidence,
    ObjectStateClient,
    PolicyAdapter,
    PolicyDecision,
)
from signet_gate.config import GateConfig
from signet_gate.errors import GateError, ReceiptRequired
from signet_gate.gate import Decision, Gate

__version__ = "0.1.0"

__all__ = [
    "AllowAllPolicy",
    "Decision",
    "EvidenceSink",
    "Gate",
    "GateConfig",
    "GateError",
    "MemoryEvidence",
    "ObjectStateClient",
    "PolicyAdapter",
    "PolicyDecision",
    "ReceiptRequired",
    "__version__",
]
