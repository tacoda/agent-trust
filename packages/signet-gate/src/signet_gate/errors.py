"""Gate errors."""

from __future__ import annotations

from signet.errors import SignetError


class GateError(SignetError):
    reason = "gate_error"


class ReceiptRequired(GateError):
    reason = "receipt_required"
