"""Signer plugins.

The authority signs credentials and grants. The local Ed25519 signer is the
development implementation; FIPSign, step-ca, SPIRE, and cloud KMS adapters fit
the same protocol.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Protocol

from signet import crypto


class Signer(Protocol):
    """A credential and grant signer."""

    @property
    def public_key(self) -> str: ...

    @property
    def kid(self) -> str: ...

    def sign(self, payload: Mapping[str, Any], payload_type: str) -> dict[str, Any]: ...


class LocalEd25519Signer:
    """A local Ed25519 signer for development and tests."""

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
        return f"LocalEd25519Signer(kid={self.kid!r})"
