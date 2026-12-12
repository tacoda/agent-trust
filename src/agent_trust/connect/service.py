"""The connect service: route an object ref, fetch state, sign a statement."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from agent_trust.connect.connectors import Connector
from agent_trust.connect.errors import UnknownObject
from agent_trust.core import crypto, models, verify


class ConnectService:
    """Hold a connector key and one connector per object scheme."""

    def __init__(
        self,
        key: crypto.KeyPair | str,
        connectors: Mapping[str, Connector],
        *,
        ttl: int = 60,
    ) -> None:
        if ttl <= 0:
            raise ValueError("ttl must be positive")
        self._key = (
            key if isinstance(key, crypto.KeyPair) else crypto.keypair_from_private_text(key)
        )
        self.connectors = dict(connectors)
        self.ttl = ttl

    @property
    def public_key(self) -> str:
        return self._key.public_text

    @property
    def kid(self) -> str:
        return self._key.kid

    @property
    def trust_store(self) -> crypto.TrustStore:
        return crypto.TrustStore.from_public_key(self._key)

    def check(self, object_ref: str, *, now: int) -> dict[str, Any]:
        scheme, _, _ = object_ref.partition(":")
        connector = self.connectors.get(scheme)
        if connector is None:
            raise UnknownObject(f"no connector for scheme {scheme!r}")
        result = connector.fetch(object_ref, now=now)
        payload = models.ObjectStatePayload(
            object=object_ref,
            state=result.state,
            attributes=dict(result.attributes),
            source=result.source,
            issued_at=now,
            expires_at=now + self.ttl,
        )
        return crypto.sign(
            payload.model_dump(mode="json"),
            models.OBJECT_STATE_TYPE,
            self._key,
        )

    def verify(
        self,
        statement: Mapping[str, Any],
        trust_store: crypto.TrustStore | None = None,
        *,
        now: int,
    ) -> models.ObjectStatePayload:
        return verify.object_state(
            statement,
            trust_store or self.trust_store,
            now=now,
        )

    def __repr__(self) -> str:
        return f"ConnectService(kid={self.kid!r}, schemes={sorted(self.connectors)})"
