"""Agent Trust: an open profile and reference implementation for agent identity.

The pure primitives live in :mod:`agent_trust.core`. Runtime components live in
``agent_trust.registry``, ``agent_trust.authority``, ``agent_trust.agent``,
``agent_trust.gate``, ``agent_trust.evidence``, ``agent_trust.attest``, and
``agent_trust.connect``. They are modules of one distribution, not separate
products.
"""

from __future__ import annotations

from agent_trust.core import (
    canonical,
    crypto,
    deny,
    errors,
    hashing,
    merkle,
    models,
    scope,
    verify,
)
from agent_trust.core.version import ENVELOPE_VERSION, SPEC_VERSION, __version__

__all__ = [
    "ENVELOPE_VERSION",
    "SPEC_VERSION",
    "__version__",
    "canonical",
    "crypto",
    "deny",
    "errors",
    "hashing",
    "merkle",
    "models",
    "scope",
    "verify",
]
