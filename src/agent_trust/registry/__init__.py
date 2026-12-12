"""Agent Trust registry: the mutable authority directory."""

from __future__ import annotations

from agent_trust.registry.client import RegistryClient
from agent_trust.registry.errors import (
    ActorNotAllowed,
    Conflict,
    IdempotencyConflict,
    InvalidTransition,
    NotFound,
    RegistryClientError,
    RegistryError,
    ScopeWiden,
    SnapshotTooOld,
    VersionConflict,
)
from agent_trust.registry.registry import Registry
from agent_trust.registry.server import serve, serve_forever
from agent_trust.registry.store import Store

__version__ = "0.1.0"

__all__ = [
    "ActorNotAllowed",
    "Conflict",
    "IdempotencyConflict",
    "InvalidTransition",
    "NotFound",
    "Registry",
    "RegistryClient",
    "RegistryClientError",
    "RegistryError",
    "ScopeWiden",
    "SnapshotTooOld",
    "Store",
    "VersionConflict",
    "__version__",
    "serve",
    "serve_forever",
]
