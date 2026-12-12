"""Agent Trust agent sidecar: key custody, credential cache, and proofs."""

from __future__ import annotations

from agent_trust.agent.errors import (
    AgentError,
    AllowlistDenied,
    CredentialExpired,
    CredentialMismatch,
    NoCredential,
    TTLExceeded,
)
from agent_trust.agent.sidecar import AgentSidecar, AgentStatus, RotationRequest

__version__ = "0.1.0"

__all__ = [
    "AgentError",
    "AgentSidecar",
    "AgentStatus",
    "AllowlistDenied",
    "CredentialExpired",
    "CredentialMismatch",
    "NoCredential",
    "RotationRequest",
    "TTLExceeded",
    "__version__",
]
