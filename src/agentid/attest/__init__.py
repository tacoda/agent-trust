"""AgentId attest: definition measurement and signed launch evidence."""

from __future__ import annotations

from agentid.attest.adapter import (
    AttestationAdapter,
    launcher_adapter,
    self_adapter,
    verify_evidence,
)
from agentid.attest.errors import (
    AttestationError,
    InvalidMeasurement,
    MissingLauncher,
    UnsupportedStrength,
)
from agentid.attest.manifest import DefinitionManifest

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
