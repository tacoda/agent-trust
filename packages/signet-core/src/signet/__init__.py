"""Signet core: the pure primitives shared by every Signet implementation.

This package performs no I/O, opens no network or database connection, holds no
key store, and makes no policy decision. A clock is passed into every verifier;
none is read implicitly.
"""

from __future__ import annotations

from signet import canonical, crypto, deny, errors, hashing, merkle, models, scope, verify
from signet.version import ENVELOPE_VERSION, SPEC_VERSION, __version__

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
