"""Evidence errors."""

from __future__ import annotations

from agentid.core.errors import AgentIdError


class EvidenceError(AgentIdError):
    reason = "evidence_error"


class DuplicateReceipt(EvidenceError):
    reason = "duplicate_receipt"


class ChainError(EvidenceError):
    reason = "evidence_chain_invalid"
