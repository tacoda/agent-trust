"""AgentId connect: signed object-state statements."""

from __future__ import annotations

from agentid.connect.connectors import (
    Connector,
    ConnectorResult,
    GitHubConnector,
    HttpConnector,
    StaticConnector,
)
from agentid.connect.errors import (
    ConnectError,
    ConnectorUnavailable,
    InvalidObjectRef,
    UnknownObject,
)
from agentid.connect.service import ConnectService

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
