"""The per-agent sidecar.

The sidecar holds the instance private key. No public method returns it. The
sidecar verifies and caches a credential, checks a local allowlist and TTL, and
signs a proof over the action, resource, input hash, credential hash, nonce, and
time window.
"""

from __future__ import annotations

import copy
import secrets
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from agent_trust.agent.errors import (
    AllowlistDenied,
    CredentialExpired,
    CredentialMismatch,
    NoCredential,
    TTLExceeded,
)
from agent_trust.core import crypto, models, verify
from agent_trust.core import scope as scope_mod


@dataclass(frozen=True)
class AgentStatus:
    instance: str | None
    public_key: str
    kid: str
    credential_exp: int | None
    proofs: int
    allowlist: tuple[str, ...]


@dataclass(frozen=True)
class RotationRequest:
    old_kid: str
    new_public_key: str
    new_kid: str


class AgentSidecar:
    """Hold one instance key and produce proofs of possession."""

    def __init__(
        self,
        key: crypto.KeyPair | str | None = None,
        *,
        allowlist: scope_mod.Scope | Mapping[str, Any] | None = None,
        max_proof_ttl: int = 30,
    ) -> None:
        if key is None:
            self._key = crypto.generate_keypair()
        elif isinstance(key, crypto.KeyPair):
            self._key = key
        else:
            self._key = crypto.keypair_from_private_text(key)
        if max_proof_ttl <= 0:
            raise ValueError("max_proof_ttl must be positive")
        self._max_proof_ttl = max_proof_ttl
        self._allowlist = scope_mod.parse_scope(allowlist) if allowlist is not None else None
        self._credential_raw: dict[str, Any] | None = None
        self._credential: models.CredentialPayload | None = None
        self._proofs = 0
        self._retired: list[tuple[crypto.KeyPair, int]] = []

    @property
    def public_key(self) -> str:
        return self._key.public_text

    @property
    def kid(self) -> str:
        return self._key.kid

    @property
    def credential(self) -> models.CredentialPayload | None:
        return self._credential

    @property
    def allowlist(self) -> scope_mod.Scope | None:
        return self._allowlist

    def __repr__(self) -> str:
        instance = None if self._credential is None else self._credential.sub.instance
        return f"AgentSidecar(instance={instance!r}, kid={self.kid!r}, proofs={self._proofs})"

    def load_credential(
        self,
        envelope: Mapping[str, Any],
        trust_store: crypto.TrustStore | Mapping[str, Any],
        *,
        now: int,
    ) -> models.CredentialPayload:
        """Verify and cache a credential bound to this sidecar's key."""

        credential = verify.credential(envelope, trust_store, now=now)
        if credential.key != self.public_key:
            raise CredentialMismatch("credential key does not match this sidecar")
        raw = envelope.get("payload")
        if not isinstance(raw, Mapping):
            raise CredentialMismatch("credential envelope has no payload object")
        self._credential_raw = copy.deepcopy(dict(raw))
        self._credential = credential
        return credential

    def proof(
        self,
        action: str,
        resource: str,
        input_hash: str,
        *,
        now: int,
        ttl: int = 30,
        nonce: str | None = None,
    ) -> dict[str, Any]:
        """Sign a proof of possession for one action, resource, and input."""

        if self._credential is None or self._credential_raw is None:
            raise NoCredential("no credential is loaded")
        if now >= self._credential.exp:
            raise CredentialExpired("the cached credential has expired")
        if ttl <= 0 or ttl > self._max_proof_ttl:
            raise TTLExceeded(f"proof ttl must be between 1 and {self._max_proof_ttl}")
        if now + ttl > self._credential.exp:
            raise TTLExceeded("proof would outlive the cached credential")

        scope_mod.validate_action(action, allow_wildcard=False)
        scope_mod.parse_resource(resource, allow_wildcards=False)
        if self._allowlist is not None and not self._allowlist.covers(action, resource):
            raise AllowlistDenied(f"{action}@{resource} is outside the local allowlist")

        payload = models.ProofPayload(
            credential_hash=models.credential_hash(self._credential_raw),
            action=action,
            resource=resource,
            input_hash=input_hash,
            nonce=nonce or "nonce-" + secrets.token_urlsafe(16),
            iat=now,
            exp=now + ttl,
            ext={},
        )
        envelope = crypto.sign(
            payload.model_dump(mode="json"),
            models.PROOF_TYPE,
            self._key,
        )
        self._proofs += 1
        return envelope

    def status(self) -> AgentStatus:
        credential = self._credential
        return AgentStatus(
            instance=None if credential is None else credential.sub.instance,
            public_key=self.public_key,
            kid=self.kid,
            credential_exp=None if credential is None else credential.exp,
            proofs=self._proofs,
            allowlist=tuple(
                str(capability)
                for capability in (self._allowlist.capabilities if self._allowlist else ())
            ),
        )

    def rotate(self, *, now: int) -> RotationRequest:
        """Generate a new instance key and retire the current key.

        The caller must request a new credential for ``new_public_key`` and load
        it. The old key is kept only until its credential expires.
        """

        self._purge_retired(now)
        old_key = self._key
        if self._credential is not None:
            self._retired.append((old_key, self._credential.exp))
        new_key = crypto.generate_keypair(old_key.alg)
        self._key = new_key
        self._credential = None
        self._credential_raw = None
        return RotationRequest(
            old_kid=old_key.kid,
            new_public_key=new_key.public_text,
            new_kid=new_key.kid,
        )

    def _purge_retired(self, now: int) -> None:
        self._retired = [(key, expires_at) for key, expires_at in self._retired if expires_at > now]
