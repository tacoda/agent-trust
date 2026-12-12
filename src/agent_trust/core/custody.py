"""Key custody interfaces.

Production deployments should keep private keys in an HSM, KMS, keychain, or a
separate process. This module defines the small signing surface those adapters
implement. It is pure: the encrypted local-file adapter lives in
``agent_trust.keyfiles``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from agent_trust.core import crypto


@runtime_checkable
class KeyCustody(Protocol):
    """The signing surface an HSM, KMS, or sidecar adapter implements."""

    @property
    def alg(self) -> str: ...

    @property
    def public_text(self) -> str: ...

    @property
    def kid(self) -> str: ...

    def sign(self, message: bytes) -> bytes: ...


@dataclass(frozen=True)
class KeyPairCustody:
    """Adapt an in-memory key pair to the custody interface."""

    key: crypto.KeyPair

    @property
    def alg(self) -> str:
        return self.key.alg

    @property
    def public_text(self) -> str:
        return self.key.public_text

    @property
    def kid(self) -> str:
        return self.key.kid

    def sign(self, message: bytes) -> bytes:
        return self.key.sign(message)
