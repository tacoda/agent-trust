"""AgentId authority: short-lived credentials and grants over a signer."""

from __future__ import annotations

from agentid.authority.authority import Authority
from agentid.authority.config import AuthorityConfig
from agentid.authority.errors import (
    AttestationInvalid,
    AttestationTooWeak,
    AuthorityError,
    DefinitionMismatch,
    DefinitionNotPublished,
    DelegationError,
    EntityNotFound,
    InactiveEntity,
    InvalidRequest,
    RegistryUnavailable,
    ScopeDenied,
    SignerUnavailable,
)
from agentid.authority.signer import LocalEd25519Signer, LocalSigner, Signer

__version__ = "0.1.0"

__all__ = [
    "AttestationInvalid",
    "AttestationTooWeak",
    "Authority",
    "AuthorityConfig",
    "AuthorityError",
    "DefinitionMismatch",
    "DefinitionNotPublished",
    "DelegationError",
    "EntityNotFound",
    "InactiveEntity",
    "InvalidRequest",
    "LocalEd25519Signer",
    "LocalSigner",
    "RegistryUnavailable",
    "ScopeDenied",
    "Signer",
    "SignerUnavailable",
    "__version__",
]
