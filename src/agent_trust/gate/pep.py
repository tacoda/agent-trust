"""Policy enforcement point helpers.

The PEP is the component that receives the actual action from the runtime and
builds the trust request. It computes the input hash from the real bytes, so an
agent cannot choose a hash that differs from the bytes the target will process.

The PEP must run outside the agent's write scope. This module makes the hash
ownership explicit in code; it cannot prove the deployment topology.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from agent_trust.core import hashing
from agent_trust.gate.gate import Decision, Gate


class PolicyEnforcementPoint:
    """Build a trust request from real input and ask the gate for a decision."""

    def __init__(self, gate: Gate) -> None:
        self.gate = gate

    def authorize(
        self,
        *,
        credential: Mapping[str, Any],
        proof: Mapping[str, Any],
        action: str,
        resource: str,
        input_bytes: bytes,
        now: int,
        attestation: Mapping[str, Any] | None = None,
        grant: Mapping[str, Any] | None = None,
        object_ref: str | None = None,
        require_object_state: bool | None = None,
        policy_context: Mapping[str, Any] | None = None,
    ) -> Decision:
        if not isinstance(input_bytes, (bytes, bytearray, memoryview)):
            raise TypeError("input_bytes must be bytes-like")
        request: dict[str, Any] = {
            "action": action,
            "resource": resource,
            "input_hash": hashing.sha256_digest(bytes(input_bytes)),
        }
        if attestation is not None:
            request["attestation"] = dict(attestation)
        if grant is not None:
            request["grant"] = dict(grant)
        if object_ref is not None:
            request["object_ref"] = object_ref
        if require_object_state is not None:
            request["require_object_state"] = require_object_state
        return self.gate.authorize(
            credential=credential,
            proof=proof,
            request=request,
            now=now,
            policy_context=policy_context,
        )
