"""Connect errors."""

from __future__ import annotations

from agentid.core.errors import AgentIdError


class ConnectError(AgentIdError):
    reason = "connect_error"


class ConnectorUnavailable(ConnectError):
    reason = "object_state_unknown"


class UnknownObject(ConnectError):
    reason = "object_state_unknown"


class InvalidObjectRef(ConnectError):
    reason = "object_state_unknown"
