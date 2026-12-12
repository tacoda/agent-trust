"""Registry errors with stable reason codes."""

from __future__ import annotations

from agent_trust.core.errors import AgentTrustError


class RegistryError(AgentTrustError):
    reason = "registry_error"


class NotFound(RegistryError):
    reason = "entity_not_found"


class Conflict(RegistryError):
    reason = "conflict"


class InvalidTransition(RegistryError):
    reason = "invalid_transition"


class ActorNotAllowed(RegistryError):
    reason = "actor_not_allowed"


class VersionConflict(RegistryError):
    reason = "version_conflict"


class SnapshotTooOld(RegistryError):
    reason = "snapshot_too_old"


class ScopeWiden(RegistryError):
    reason = "scope_widen_denied"


class IdempotencyConflict(RegistryError):
    reason = "idempotency_conflict"


class RegistryClientError(RegistryError):
    """A remote registry returned an error or is unreachable."""

    reason = "registry_unavailable"

    def __init__(self, code: str, message: str, details=None) -> None:
        super().__init__(message, reason=code, details=details)
