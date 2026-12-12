"""Attestation errors."""

from __future__ import annotations

from signet.errors import SignetError


class AttestationError(SignetError):
    reason = "attestation_invalid"


class InvalidMeasurement(AttestationError):
    reason = "attestation_invalid"


class MissingLauncher(AttestationError):
    reason = "attestation_invalid"


class UnsupportedStrength(AttestationError):
    reason = "attestation_invalid"
