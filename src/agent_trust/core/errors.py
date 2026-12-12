"""Typed exceptions carrying stable reason codes."""

from __future__ import annotations

from typing import Any

from agent_trust.core.deny import DenyReason


class AgentTrustError(Exception):
    """Base error for the Agent Trust core library."""

    reason: str = "agent_trust_error"

    def __init__(
        self,
        message: str,
        *,
        reason: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        if reason is not None:
            self.reason = reason
        self.details = details or {}

    def to_dict(self) -> dict[str, Any]:
        return {"code": self.reason, "message": self.message, "details": self.details}


class CanonicalJSONError(AgentTrustError):
    reason = DenyReason.CANONICAL_JSON_INVALID


class EnvelopeError(AgentTrustError):
    reason = DenyReason.ENVELOPE_INVALID


class UntrustedKeyError(EnvelopeError):
    reason = DenyReason.UNTRUSTED_KEY


class InvalidSignatureError(EnvelopeError):
    reason = DenyReason.SIGNATURE_INVALID


class AlgorithmError(EnvelopeError):
    reason = DenyReason.ALGORITHM_NOT_ALLOWED


class UnsupportedCriticalExtensionError(EnvelopeError):
    reason = DenyReason.UNSUPPORTED_CRITICAL_EXTENSION


class PayloadTypeError(EnvelopeError):
    reason = DenyReason.PAYLOAD_TYPE_MISMATCH


class ScopeError(AgentTrustError):
    reason = "scope_invalid"


class ModelError(AgentTrustError):
    reason = "model_invalid"


class VerificationError(AgentTrustError):
    """A verification failed with a stable deny reason."""

    reason = DenyReason.VERIFICATION_FAILED

    def __init__(
        self,
        reason: DenyReason | str,
        message: str | None = None,
        *,
        details: dict[str, Any] | None = None,
    ) -> None:
        code = str(reason)
        super().__init__(message or code, reason=code, details=details)
