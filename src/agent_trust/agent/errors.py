"""Agent sidecar errors with stable reason codes."""

from __future__ import annotations

from agent_trust.core.errors import AgentTrustError


class AgentError(AgentTrustError):
    reason = "agent_error"


class NoCredential(AgentError):
    reason = "credential_missing"


class CredentialMismatch(AgentError):
    reason = "credential_key_mismatch"


class CredentialExpired(AgentError):
    reason = "credential_expired"


class AllowlistDenied(AgentError):
    reason = "scope_denied"


class TTLExceeded(AgentError):
    reason = "ttl_exceeded"
