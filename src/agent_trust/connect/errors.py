"""Connect errors."""

from __future__ import annotations

from agent_trust.core.errors import AgentTrustError


class ConnectError(AgentTrustError):
    reason = "connect_error"


class ConnectorUnavailable(ConnectError):
    reason = "object_state_unknown"


class UnknownObject(ConnectError):
    reason = "object_state_unknown"


class InvalidObjectRef(ConnectError):
    reason = "object_state_unknown"
