"""Connect errors."""

from __future__ import annotations

from signet.errors import SignetError


class ConnectError(SignetError):
    reason = "connect_error"


class ConnectorUnavailable(ConnectError):
    reason = "object_state_unknown"


class UnknownObject(ConnectError):
    reason = "object_state_unknown"


class InvalidObjectRef(ConnectError):
    reason = "object_state_unknown"
