"""Signer plugins.

The authority signs credentials and grants. The local signer is the development
implementation; FIPSign, step-ca, SPIRE, and cloud KMS adapters fit the same
protocol.
"""

from __future__ import annotations

import copy
from collections.abc import Mapping
from typing import Any, Protocol

from agent_trust.core import crypto
from agent_trust.core.custody import KeyCustody


class Signer(Protocol):
    """A credential and grant signer."""

    @property
    def public_key(self) -> str: ...

    @property
    def kid(self) -> str: ...

    def sign(self, payload: Mapping[str, Any], payload_type: str) -> dict[str, Any]: ...


class CustodySigner:
    """Adapt a KeyCustody implementation to the authority Signer protocol."""

    def __init__(self, custody: KeyCustody) -> None:
        self.custody = custody

    @property
    def public_key(self) -> str:
        return self.custody.public_text

    @property
    def kid(self) -> str:
        return self.custody.kid

    def sign(self, payload: Mapping[str, Any], payload_type: str) -> dict[str, Any]:
        if payload.get("type") != payload_type:
            raise crypto.PayloadTypeError("payload type field does not match the requested type")
        signature = self.custody.sign(crypto.signed_bytes(payload, payload_type))
        return {
            "payload": copy.deepcopy(dict(payload)),
            "sig": {
                "alg": self.custody.alg,
                "kid": self.custody.kid,
                "value": crypto.b64u_encode(signature),
            },
        }

    def __repr__(self) -> str:
        return f"CustodySigner(kid={self.kid!r})"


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
