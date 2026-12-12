"""Evidence errors."""

from __future__ import annotations

from signet.errors import SignetError


class EvidenceError(SignetError):
    reason = "evidence_error"


class DuplicateReceipt(EvidenceError):
    reason = "duplicate_receipt"


class ChainError(EvidenceError):
    reason = "evidence_chain_invalid"
