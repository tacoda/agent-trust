from __future__ import annotations

import pytest

from agent_trust.agent import AgentSidecar
from agent_trust.core import hashing
from agent_trust.gate import PolicyEnforcementPoint

T0 = 1_786_000_000
ACTION = "github.issue.read"
RESOURCE = "repo:acme/widgets"
INPUT = b'{"issue": 42}'


def _proof(keys, authority, credential, input_hash, *, now=T0 + 2):
    sidecar = AgentSidecar(keys.instance)
    sidecar.load_credential(credential, authority.trust_store, now=now - 1)
    return sidecar.proof(ACTION, RESOURCE, input_hash, now=now)


def test_pep_computes_the_input_hash_from_bytes(gate, keys, authority, issued_credential_envelope):
    input_hash = hashing.sha256_digest(INPUT)
    proof = _proof(keys, authority, issued_credential_envelope, input_hash)
    pep = PolicyEnforcementPoint(gate)
    decision = pep.authorize(
        credential=issued_credential_envelope,
        proof=proof,
        action=ACTION,
        resource=RESOURCE,
        input_bytes=INPUT,
        now=T0 + 3,
    )
    assert decision.allowed
    assert decision.receipt is not None


def test_pep_rejects_a_proof_for_different_input(gate, keys, authority, issued_credential_envelope):
    wrong_hash = hashing.sha256_digest(b"other input")
    proof = _proof(keys, authority, issued_credential_envelope, wrong_hash)
    pep = PolicyEnforcementPoint(gate)
    decision = pep.authorize(
        credential=issued_credential_envelope,
        proof=proof,
        action=ACTION,
        resource=RESOURCE,
        input_bytes=INPUT,
        now=T0 + 3,
    )
    assert not decision.allowed
    assert decision.reason == "proof_binding_mismatch"


def test_pep_requires_bytes(gate, keys, authority, issued_credential_envelope):
    proof = _proof(
        keys,
        authority,
        issued_credential_envelope,
        hashing.sha256_digest(INPUT),
    )
    pep = PolicyEnforcementPoint(gate)
    with pytest.raises(TypeError):
        pep.authorize(
            credential=issued_credential_envelope,
            proof=proof,
            action=ACTION,
            resource=RESOURCE,
            input_bytes="not bytes",  # type: ignore[arg-type]
            now=T0 + 3,
        )
