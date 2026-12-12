"""Agent Trust attest: definition measurement and signed launch evidence."""

from __future__ import annotations

from agent_trust.attest.adapter import (
    AttestationAdapter,
    launcher_adapter,
    self_adapter,
    verify_evidence,
)
from agent_trust.attest.errors import (
    AttestationError,
    InvalidMeasurement,
    MissingLauncher,
    UnsupportedStrength,
)
from agent_trust.attest.hardware import (
    CommandQuoteVerifier,
    HardwareAttestationVerifier,
    QuoteVerifier,
    sign_quote,
)
from agent_trust.attest.manifest import DefinitionManifest

__version__ = "0.1.0"

__all__ = [
    "AttestationAdapter",
    "AttestationError",
    "CommandQuoteVerifier",
    "DefinitionManifest",
    "HardwareAttestationVerifier",
    "InvalidMeasurement",
    "MissingLauncher",
    "QuoteVerifier",
    "UnsupportedStrength",
    "__version__",
    "launcher_adapter",
    "self_adapter",
    "sign_quote",
    "verify_evidence",
]
