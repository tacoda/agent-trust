"""Signet attest: definition measurement and signed launch evidence."""

from __future__ import annotations

from signet_attest.adapter import (
    AttestationAdapter,
    launcher_adapter,
    self_adapter,
    verify_evidence,
)
from signet_attest.errors import (
    AttestationError,
    InvalidMeasurement,
    MissingLauncher,
    UnsupportedStrength,
)
from signet_attest.manifest import DefinitionManifest

__version__ = "0.1.0"

__all__ = [
    "AttestationAdapter",
    "AttestationError",
    "DefinitionManifest",
    "InvalidMeasurement",
    "MissingLauncher",
    "UnsupportedStrength",
    "__version__",
    "launcher_adapter",
    "self_adapter",
    "verify_evidence",
]
