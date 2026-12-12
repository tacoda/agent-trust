"""Attestation errors."""

from __future__ import annotations

from agent_trust.core.errors import AgentTrustError


class AttestationError(AgentTrustError):
    reason = "attestation_invalid"


class InvalidMeasurement(AttestationError):
    reason = "attestation_invalid"


class MissingLauncher(AttestationError):
    reason = "attestation_invalid"


class UnsupportedStrength(AttestationError):
    reason = "attestation_invalid"
