"""Authority errors with stable reason codes."""

from __future__ import annotations

from agent_trust.core.errors import AgentTrustError


class AuthorityError(AgentTrustError):
    reason = "authority_error"


class EntityNotFound(AuthorityError):
    reason = "entity_not_found"


class InactiveEntity(AuthorityError):
    reason = "entity_not_active"


class DefinitionNotPublished(AuthorityError):
    reason = "definition_not_published"


class DefinitionMismatch(AuthorityError):
    reason = "definition_digest_mismatch"


class ScopeDenied(AuthorityError):
    reason = "scope_denied"


class DelegationError(AuthorityError):
    reason = "delegation_invalid"


class SignerUnavailable(AuthorityError):
    reason = "signer_unavailable"


class RegistryUnavailable(AuthorityError):
    reason = "registry_unavailable"


class InvalidRequest(AuthorityError):
    reason = "invalid_request"


class AttestationInvalid(AuthorityError):
    reason = "attestation_invalid"


class AttestationTooWeak(AuthorityError):
    reason = "attestation_too_weak"
