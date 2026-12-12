"""Agent sidecar errors with stable reason codes."""

from __future__ import annotations

from agentid.core.errors import AgentIdError


class AgentError(AgentIdError):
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
