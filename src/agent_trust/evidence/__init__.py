"""Agent Trust evidence: append-only receipts and a hash chain."""

from __future__ import annotations

from agent_trust.evidence.anchor import (
    CheckpointAnchor,
    CommandCheckpointAnchor,
    FileCheckpointAnchor,
)
from agent_trust.evidence.errors import ChainError, DuplicateReceipt, EvidenceError
from agent_trust.evidence.store import (
    EvidenceReport,
    EvidenceStore,
    ReceiptRecord,
    verify_bundle,
)

__version__ = "0.1.0"

__all__ = [
    "ChainError",
    "CheckpointAnchor",
    "CommandCheckpointAnchor",
    "DuplicateReceipt",
    "EvidenceError",
    "EvidenceReport",
    "EvidenceStore",
    "FileCheckpointAnchor",
    "ReceiptRecord",
    "__version__",
    "verify_bundle",
]
