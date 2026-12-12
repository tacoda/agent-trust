"""Vendor-rooted hardware attestation.

A signed hardware quote binds a vendor, a definition digest, an instance, a
nonce, and a measurement. The gate verifies the vendor signature against a
pinned vendor root. A deployment can also supply a vendor-specific quote parser
through ``QuoteVerifier``; that parser validates the raw TPM, Secure Enclave, or
cloud quote format.
"""

from __future__ import annotations

import json
import subprocess
from collections.abc import Mapping, Sequence
from typing import Any, Protocol

from agent_trust.attest.errors import AttestationError
from agent_trust.core import crypto, models, verify


class QuoteVerifier(Protocol):
    """Validate a raw vendor quote beyond the signed envelope."""

    def verify(
        self,
        quote: str,
        *,
        quote_format: str | None,
        expected_nonce: str,
        definition_digest: str,
        instance: str,
    ) -> None: ...


class HardwareAttestationVerifier:
    """Verify a vendor-signed quote against a pinned vendor trust store."""

    def __init__(
        self,
        vendor_store: crypto.TrustStore,
        *,
        quote_verifier: QuoteVerifier | None = None,
        require_quote: bool = False,
    ) -> None:
        self.vendor_store = vendor_store
        self.quote_verifier = quote_verifier
        self.require_quote = require_quote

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
        value = verify.hardware_quote(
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
        if value.quote is None:
            if self.require_quote:
                raise AttestationError("hardware quote is missing the raw quote")
            return value
        if self.quote_verifier is None:
            if self.require_quote:
                raise AttestationError("hardware quote verifier is not configured")
            return value
        if nonce is None or definition_digest is None or instance is None:
            raise AttestationError(
                "raw quote verification needs nonce, definition, and instance bindings"
            )
        self.quote_verifier.verify(
            value.quote,
            quote_format=value.quote_format,
            expected_nonce=nonce,
            definition_digest=definition_digest,
            instance=instance,
        )
        return value


class CommandQuoteVerifier:
    """Run a vendor quote parser as an external command.

    The command receives a JSON object on stdin with ``quote``, ``quote_format``,
    ``nonce``, ``definition_digest``, and ``instance``. Exit 0 means the quote is
    valid.
    """

    def __init__(self, command: Sequence[str], *, timeout: float = 30.0) -> None:
        self.command = tuple(command)
        if not self.command:
            raise ValueError("quote verifier command must not be empty")
        self.timeout = timeout

    def verify(
        self,
        quote: str,
        *,
        quote_format: str | None,
        expected_nonce: str,
        definition_digest: str,
        instance: str,
    ) -> None:
        payload = json.dumps(
            {
                "quote": quote,
                "quote_format": quote_format,
                "nonce": expected_nonce,
                "definition_digest": definition_digest,
                "instance": instance,
            },
            sort_keys=True,
        ).encode("utf-8")
        try:
            completed = subprocess.run(
                self.command,
                input=payload,
                capture_output=True,
                check=False,
                timeout=self.timeout,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise AttestationError(f"quote verifier failed: {exc}") from exc
        if completed.returncode != 0:
            detail = completed.stderr.decode("utf-8", errors="replace").strip()
            raise AttestationError(f"quote verifier rejected the quote: {detail[:200]}")


def sign_quote(
    payload: Mapping[str, Any],
    vendor_key: crypto.KeyPair,
) -> dict[str, Any]:
    """Sign a quote payload with a vendor key. Test and adapter helper."""

    return crypto.sign(payload, models.HARDWARE_QUOTE_TYPE, vendor_key)
