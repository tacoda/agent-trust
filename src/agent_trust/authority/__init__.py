"""Agent Trust authority: short-lived credentials and grants over a signer."""

from __future__ import annotations

from agent_trust.authority.authority import Authority
from agent_trust.authority.config import AuthorityConfig
from agent_trust.authority.errors import (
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
from agent_trust.authority.signer import (
    CustodySigner,
    LocalSigner,
    Signer,
)

__version__ = "0.1.0"

__all__ = [
    "AttestationInvalid",
    "AttestationTooWeak",
    "Authority",
    "AuthorityConfig",
    "AuthorityError",
    "CustodySigner",
    "DefinitionMismatch",
    "DefinitionNotPublished",
    "DelegationError",
    "EntityNotFound",
    "InactiveEntity",
    "InvalidRequest",
    "LocalSigner",
    "RegistryUnavailable",
    "ScopeDenied",
    "Signer",
    "SignerUnavailable",
    "__version__",
]
