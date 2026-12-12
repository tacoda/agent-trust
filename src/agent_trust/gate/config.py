"""Gate configuration."""

from __future__ import annotations

from dataclasses import dataclass

from agent_trust.core import models


@dataclass(frozen=True)
class GateConfig:
    """Verification settings for one gate instance."""

    gate_id: str = "gate:acme"
    issuer_id: str | None = None
    registry_id: str | None = None
    skew: int = 0
    max_snapshot_age: int | None = 60
    max_snapshot_ttl: int | None = 300
    max_proof_ttl: int | None = 60
    min_attestation: models.AttestationStrength = models.AttestationStrength.SELF
    require_object_state: bool = False
    require_attestation_evidence: bool = True
    require_hardware_quote: bool = False
    max_hardware_quote_age: int | None = 300
    require_signed_grant: bool = True
    require_publisher_signature: bool = False
    require_receipts: bool = True
    snapshot_cache_ttl: int = 0

    def __post_init__(self) -> None:
        if not isinstance(self.gate_id, str) or not self.gate_id.startswith("gate:"):
            raise ValueError("gate_id must start with 'gate:'")
        if self.skew < 0:
            raise ValueError("skew must be non-negative")
        if self.max_snapshot_age is not None and self.max_snapshot_age <= 0:
            raise ValueError("max_snapshot_age must be positive or None")
        if self.max_snapshot_ttl is not None and self.max_snapshot_ttl <= 0:
            raise ValueError("max_snapshot_ttl must be positive or None")
        if self.max_proof_ttl is not None and self.max_proof_ttl <= 0:
            raise ValueError("max_proof_ttl must be positive or None")
        if self.snapshot_cache_ttl < 0:
            raise ValueError("snapshot_cache_ttl must be non-negative")
        if self.max_hardware_quote_age is not None and self.max_hardware_quote_age <= 0:
            raise ValueError("max_hardware_quote_age must be positive or None")
        if isinstance(self.min_attestation, str):
            object.__setattr__(
                self,
                "min_attestation",
                models.AttestationStrength(self.min_attestation),
            )
