"""Gate errors."""

from __future__ import annotations

from agent_trust.core.errors import AgentTrustError


class GateError(AgentTrustError):
    reason = "gate_error"


class ReceiptRequired(GateError):
    reason = "receipt_required"
