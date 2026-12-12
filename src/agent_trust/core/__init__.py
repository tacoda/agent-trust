"""Agent Trust core: the pure primitives shared by every implementation.

This package performs no I/O, opens no network or database connection, holds no
key store, and makes no policy decision. A clock is passed into every verifier;
none is read implicitly.
"""

from __future__ import annotations

from agent_trust.core import (
    anchors,
    canonical,
    crypto,
    custody,
    deny,
    errors,
    hashing,
    merkle,
    models,
    publisher,
    scope,
    verify,
)
from agent_trust.core.version import ENVELOPE_VERSION, SPEC_VERSION, __version__

__all__ = [
    "ENVELOPE_VERSION",
    "SPEC_VERSION",
    "__version__",
    "anchors",
    "canonical",
    "crypto",
    "custody",
    "deny",
    "errors",
    "hashing",
    "merkle",
    "models",
    "publisher",
    "scope",
    "verify",
]
