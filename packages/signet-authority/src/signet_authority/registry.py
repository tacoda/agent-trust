"""Registry interfaces used by the authority.

The authority does not import the registry implementation. It needs one signed
snapshot read and one grant-record write. A local registry, a Unix-socket
client, and a test fake all satisfy the same protocol.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any, Protocol


class RegistryClient(Protocol):
    def snapshot(
        self,
        ids: Sequence[str] | None = None,
        *,
        now: int,
        min_version: int | None = None,
    ) -> dict[str, Any]: ...

    def register(
        self,
        payload: Mapping[str, Any],
        *,
        actor: str,
        now: int,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]: ...
