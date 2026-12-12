"""Vendor-rooted hardware attestation.

A real platform or hardware adapter parses a TPM, Secure Enclave, or vendor
quote and verifies it against a pinned vendor root. This module defines the
small adapter surface and verifies the vendor's signature over the quote
payload. A deployment still needs a vendor-specific quote parser and root.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from agent_trust.core import crypto, models, verify


class HardwareAttestationVerifier:
    """Verify a vendor-signed quote against a pinned vendor trust store."""

    def __init__(self, vendor_store: crypto.TrustStore) -> None:
        self.vendor_store = vendor_store

    def verify(
        self,
        envelope: Mapping[str, Any],
        *,
        minimum: models.AttestationStrength | str = models.AttestationStrength.PLATFORM,
        now: int | None = None,
        max_age: int | None = None,
        skew: int = 0,
        definition_digest: str | None = None,
        instance: str | None = None,
        nonce: str | None = None,
    ) -> models.HardwareQuotePayload:
        return verify.hardware_quote(
            envelope,
            self.vendor_store,
            minimum=minimum,
            now=now,
            max_age=max_age,
            skew=skew,
            definition_digest=definition_digest,
            instance=instance,
            nonce=nonce,
        )


def sign_quote(
    payload: Mapping[str, Any],
    vendor_key: crypto.KeyPair,
) -> dict[str, Any]:
    """Sign a quote payload with a vendor key. Test and adapter helper."""

    return crypto.sign(payload, models.HARDWARE_QUOTE_TYPE, vendor_key)
