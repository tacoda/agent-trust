"""Attestation errors."""

from __future__ import annotations

from agentid.core.errors import AgentIdError


class AttestationError(AgentIdError):
    reason = "attestation_invalid"


class InvalidMeasurement(AttestationError):
    reason = "attestation_invalid"


class MissingLauncher(AttestationError):
    reason = "attestation_invalid"


class UnsupportedStrength(AttestationError):
    reason = "attestation_invalid"
