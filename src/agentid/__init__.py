"""AgentId: an open profile and reference implementation for agent identity.

The pure primitives live in :mod:`agentid.core`. Runtime components live in
``agentid.registry``, ``agentid.authority``, ``agentid.agent``,
``agentid.gate``, ``agentid.evidence``, ``agentid.attest``, and
``agentid.connect``. They are modules of one distribution, not separate
products.
"""

from __future__ import annotations

from agentid.core import (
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
from agentid.core.version import ENVELOPE_VERSION, SPEC_VERSION, __version__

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
