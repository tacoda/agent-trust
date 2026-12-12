"""Authority configuration."""

from __future__ import annotations

from dataclasses import dataclass

from agent_trust.core import models


@dataclass(frozen=True)
class AuthorityConfig:
    """Lifetimes and trust limits for one authority instance."""

    issuer_id: str = "authority:acme"
    credential_ttl: int = 900
    grant_ttl: int = 3600
    max_grant_ttl: int = 86400
    max_snapshot_age: int | None = 60
    min_attestation: models.AttestationStrength = models.AttestationStrength.SELF
    require_attestation_evidence: bool = False
    require_publisher_signature: bool = False

    def __post_init__(self) -> None:
        if self.credential_ttl <= 0:
            raise ValueError("credential_ttl must be positive")
        if self.grant_ttl <= 0:
            raise ValueError("grant_ttl must be positive")
        if self.max_grant_ttl < self.grant_ttl:
            raise ValueError("max_grant_ttl must be at least grant_ttl")
        if self.max_snapshot_age is not None and self.max_snapshot_age <= 0:
            raise ValueError("max_snapshot_age must be positive or None")
        if isinstance(self.min_attestation, str):
            object.__setattr__(
                self,
                "min_attestation",
                models.AttestationStrength(self.min_attestation),
            )
