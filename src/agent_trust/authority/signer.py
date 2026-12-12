"""Signer plugins.

The authority signs credentials and grants. The local signer is the development
implementation; FIPSign, step-ca, SPIRE, and cloud KMS adapters fit the same
protocol.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Protocol

from agent_trust.core import crypto


class Signer(Protocol):
    """A credential and grant signer."""

    @property
    def public_key(self) -> str: ...

    @property
    def kid(self) -> str: ...

    def sign(self, payload: Mapping[str, Any], payload_type: str) -> dict[str, Any]: ...


class LocalSigner:
    """A local signer over one key or a hybrid key set."""

    def __init__(self, key: crypto.KeyPair | str) -> None:
        self._key = (
            key if isinstance(key, crypto.KeyPair) else crypto.keypair_from_private_text(key)
        )

    @property
    def public_key(self) -> str:
        return self._key.public_text

    @property
    def kid(self) -> str:
        return self._key.kid

    def sign(self, payload: Mapping[str, Any], payload_type: str) -> dict[str, Any]:
        return crypto.sign(payload, payload_type, self._key)

    def __repr__(self) -> str:
        return f"LocalSigner(kid={self.kid!r})"


# Backward-compatible name. The class is not Ed25519-only.
LocalEd25519Signer = LocalSigner
