"""Agent Trust connect: signed object-state statements."""

from __future__ import annotations

from agent_trust.connect.connectors import (
    Connector,
    ConnectorResult,
    GitHubConnector,
    HttpConnector,
    StaticConnector,
)
from agent_trust.connect.errors import (
    ConnectError,
    ConnectorUnavailable,
    InvalidObjectRef,
    UnknownObject,
)
from agent_trust.connect.service import ConnectService

__version__ = "0.1.0"

__all__ = [
    "ConnectError",
    "ConnectService",
    "Connector",
    "ConnectorResult",
    "ConnectorUnavailable",
    "GitHubConnector",
    "HttpConnector",
    "InvalidObjectRef",
    "StaticConnector",
    "UnknownObject",
    "__version__",
]
