"""Gate errors."""

from __future__ import annotations

from agentid.core.errors import AgentIdError


class GateError(AgentIdError):
    reason = "gate_error"


class ReceiptRequired(GateError):
    reason = "receipt_required"
