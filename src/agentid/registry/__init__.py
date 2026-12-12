"""AgentId registry: the mutable authority directory."""

from __future__ import annotations

from agentid.registry.client import RegistryClient
from agentid.registry.errors import (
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
from agentid.registry.registry import Registry
from agentid.registry.server import serve, serve_forever
from agentid.registry.store import Store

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
