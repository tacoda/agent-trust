"""Evidence errors."""

from __future__ import annotations

from agent_trust.core.errors import AgentTrustError


class EvidenceError(AgentTrustError):
    reason = "evidence_error"


class DuplicateReceipt(EvidenceError):
    reason = "duplicate_receipt"


class ChainError(EvidenceError):
    reason = "evidence_chain_invalid"
