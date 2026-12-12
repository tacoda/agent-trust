"""Measurement adapters.

An adapter produces a signed `agent-trust.attestation.v1` payload. It does not decide
which strength is acceptable; the issuer and gate do.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from agent_trust.attest.errors import InvalidMeasurement, MissingLauncher, UnsupportedStrength
from agent_trust.attest.manifest import DefinitionManifest
from agent_trust.core import crypto, hashing, models, verify


class AttestationAdapter:
    """Measure one definition and sign the evidence with an adapter key."""

    def __init__(
        self,
        key: crypto.KeyPair | str,
        *,
        strength: str | models.AttestationStrength,
        launcher: str | None = None,
    ) -> None:
        self._key = (
            key if isinstance(key, crypto.KeyPair) else crypto.keypair_from_private_text(key)
        )
        self.strength = models.AttestationStrength(strength)
        if self.strength is not models.AttestationStrength.SELF and launcher is None:
            raise MissingLauncher(f"strength {self.strength.value!r} needs a launcher id")
        self.launcher = launcher

    @property
    def public_key(self) -> str:
        return self._key.public_text

    @property
    def kid(self) -> str:
        return self._key.kid

    def measure(
        self,
        definition: DefinitionManifest | Mapping[str, Any] | str,
        instance: str,
        *,
        now: int,
        environment: Mapping[str, Any] | str | None = None,
        launcher: str | None = None,
        strength: str | models.AttestationStrength | None = None,
    ) -> dict[str, Any]:
        measured_strength = (
            self.strength if strength is None else models.AttestationStrength(strength)
        )
        if measured_strength != self.strength:
            raise UnsupportedStrength("an adapter cannot measure above or below its own strength")
        launcher_value = launcher if launcher is not None else self.launcher
        if measured_strength is not models.AttestationStrength.SELF and launcher_value is None:
            raise MissingLauncher(f"strength {measured_strength.value!r} needs a launcher id")
        payload = models.AttestationPayload(
            definition_digest=_digest(definition, "definition"),
            environment_digest=(
                None if environment is None else _digest(environment, "environment")
            ),
            instance=instance,
            launcher=launcher_value,
            measured_at=now,
            strength=measured_strength,
        )
        return crypto.sign(
            payload.model_dump(mode="json"),
            models.ATTESTATION_TYPE,
            self._key,
        )

    def verify(
        self,
        envelope: Mapping[str, Any],
        trust_store: crypto.TrustStore,
        *,
        minimum: str | models.AttestationStrength,
        now: int | None = None,
    ) -> models.AttestationPayload:
        return verify.attestation(
            envelope,
            trust_store,
            minimum=models.AttestationStrength(minimum),
            now=now,
        )

    def __repr__(self) -> str:
        return f"AttestationAdapter(kid={self.kid!r}, strength={self.strength.value!r})"


def self_adapter(key: crypto.KeyPair | str) -> AttestationAdapter:
    return AttestationAdapter(key, strength=models.AttestationStrength.SELF)


def launcher_adapter(key: crypto.KeyPair | str, launcher: str) -> AttestationAdapter:
    return AttestationAdapter(
        key,
        strength=models.AttestationStrength.LAUNCHER,
        launcher=launcher,
    )


def verify_evidence(
    envelope: Mapping[str, Any],
    trust_store: crypto.TrustStore,
    *,
    minimum: str | models.AttestationStrength,
    now: int | None = None,
) -> models.AttestationPayload:
    return verify.attestation(
        envelope,
        trust_store,
        minimum=models.AttestationStrength(minimum),
        now=now,
    )


def _digest(value: DefinitionManifest | Mapping[str, Any] | str, label: str) -> str:
    if isinstance(value, DefinitionManifest):
        return value.digest()
    if isinstance(value, str):
        if not hashing.is_digest(value):
            raise InvalidMeasurement(f"{label} string is not a sha256 digest")
        return value
    if isinstance(value, Mapping):
        return hashing.canonical_digest(dict(value))
    raise InvalidMeasurement(f"{label} must be a manifest, mapping, or digest")
