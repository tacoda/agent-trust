"""AgentId gate: one action, one decision, one receipt."""

from __future__ import annotations

from agentid.gate.adapters import (
    AllowAllPolicy,
    EvidenceSink,
    MemoryEvidence,
    ObjectStateClient,
    PolicyAdapter,
    PolicyDecision,
)
from agentid.gate.config import GateConfig
from agentid.gate.errors import GateError, ReceiptRequired
from agentid.gate.gate import Decision, Gate
from agentid.gate.state import GateStateStore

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
    "ReceiptRequired",
    "__version__",
]
