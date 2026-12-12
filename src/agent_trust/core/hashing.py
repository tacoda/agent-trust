"""SHA-256 digest helpers.

Signed payloads use the string form ``sha256:<64 lowercase hex characters>``.
The prefix keeps the algorithm explicit and leaves room for a future digest
profile without changing the surrounding schema.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any

from agent_trust.core import canonical

DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


def sha256_digest(data: bytes) -> str:
    """Return ``sha256:<hex>`` for ``data``."""

    return "sha256:" + hashlib.sha256(data).hexdigest()


def parse_digest(text: str) -> bytes:
    """Decode a ``sha256:<hex>`` string into its 32 raw bytes."""

    if not isinstance(text, str) or not DIGEST_RE.fullmatch(text):
        raise ValueError("expected sha256:<64 lowercase hex characters>")
    return bytes.fromhex(text[len("sha256:") :])


def is_digest(text: object) -> bool:
    """Return whether ``text`` is a well-formed digest string."""

    return isinstance(text, str) and DIGEST_RE.fullmatch(text) is not None


def canonical_digest(value: Any) -> str:
    """Return the digest of the canonical JSON bytes of ``value``."""

    return sha256_digest(canonical.encode(value))
