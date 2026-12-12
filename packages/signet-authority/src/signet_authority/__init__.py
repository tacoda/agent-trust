"""Signet authority: short-lived credentials and grants over a signer."""

from __future__ import annotations

from signet_authority.authority import Authority
from signet_authority.config import AuthorityConfig
from signet_authority.errors import (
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
from signet_authority.signer import LocalEd25519Signer, Signer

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
    "RegistryUnavailable",
    "ScopeDenied",
    "Signer",
    "SignerUnavailable",
    "__version__",
]
