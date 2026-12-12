"""AgentId evidence: append-only receipts and a hash chain."""

from __future__ import annotations

from agentid.evidence.errors import ChainError, DuplicateReceipt, EvidenceError
from agentid.evidence.store import (
    EvidenceReport,
    EvidenceStore,
    ReceiptRecord,
    verify_bundle,
)

__version__ = "0.1.0"

__all__ = [
    "ChainError",
    "DuplicateReceipt",
    "EvidenceError",
    "EvidenceReport",
    "EvidenceStore",
    "ReceiptRecord",
    "__version__",
    "verify_bundle",
]
