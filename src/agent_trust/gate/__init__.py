"""Agent Trust gate: one action, one decision, one receipt."""

from __future__ import annotations

from agent_trust.gate.adapters import (
    AllowAllPolicy,
    EvidenceSink,
    MemoryEvidence,
    ObjectStateClient,
    PolicyAdapter,
    PolicyDecision,
)
from agent_trust.gate.config import GateConfig
from agent_trust.gate.errors import GateError, ReceiptRequired
from agent_trust.gate.gate import Decision, Gate
from agent_trust.gate.pep import PolicyEnforcementPoint
from agent_trust.gate.state import GateStateStore

__version__ = "0.1.0"

__all__ = [
    "AllowAllPolicy",
    "Decision",
    "EvidenceSink",
    "Gate",
    "GateConfig",
    "GateError",
    "GateStateStore",
    "MemoryEvidence",
    "ObjectStateClient",
    "PolicyAdapter",
    "PolicyDecision",
    "PolicyEnforcementPoint",
    "ReceiptRequired",
    "__version__",
]
