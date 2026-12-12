"""Signet connect: signed object-state statements."""

from __future__ import annotations

from signet_connect.connectors import (
    Connector,
    ConnectorResult,
    GitHubConnector,
    HttpConnector,
    StaticConnector,
)
from signet_connect.errors import (
    ConnectError,
    ConnectorUnavailable,
    InvalidObjectRef,
    UnknownObject,
)
from signet_connect.service import ConnectService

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
