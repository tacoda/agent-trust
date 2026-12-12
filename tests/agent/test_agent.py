from __future__ import annotations

import pytest

from agent_trust import models, scope, verify
from agent_trust.agent import (
    AgentSidecar,
    AllowlistDenied,
    CredentialExpired,
    CredentialMismatch,
    NoCredential,
    TTLExceeded,
)

T0 = 1_786_000_000
INPUT_HASH = "sha256:" + "55" * 32


def test_load_and_proof(keys, authority, issued_credential_envelope):
    sidecar = AgentSidecar(keys.instance)
    sidecar.load_credential(issued_credential_envelope, authority.trust_store, now=T0 + 1)
    request = {
        "action": "github.issue.read",
        "resource": "repo:acme/widgets",
        "input_hash": INPUT_HASH,
    }
    envelope = sidecar.proof(
        request["action"], request["resource"], request["input_hash"], now=T0 + 2
    )
    proof = verify.proof(
        envelope,
        credential=issued_credential_envelope["payload"],
        request=request,
        now=T0 + 3,
    )
    assert proof.credential_hash == models.credential_hash(issued_credential_envelope["payload"])


def test_no_credential(keys):
    sidecar = AgentSidecar(keys.instance)
    with pytest.raises(NoCredential):
        sidecar.proof("github.issue.read", "repo:acme/widgets", INPUT_HASH, now=T0)


def test_key_mismatch(keys, authority, issued_credential_envelope):
    sidecar = AgentSidecar(keys.attacker)
    with pytest.raises(CredentialMismatch):
        sidecar.load_credential(issued_credential_envelope, authority.trust_store, now=T0 + 1)


def test_allowlist(keys, authority, issued_credential_envelope):
    allowlist = scope.Scope.from_dict(
        {
            "capabilities": [
                {"action": "github.issue.read", "resource": "repo:acme/*"},
            ]
        }
    )
    sidecar = AgentSidecar(keys.instance, allowlist=allowlist)
    sidecar.load_credential(issued_credential_envelope, authority.trust_store, now=T0 + 1)
    sidecar.proof("github.issue.read", "repo:acme/widgets", INPUT_HASH, now=T0 + 2)
    with pytest.raises(AllowlistDenied):
        sidecar.proof("github.issue.read", "repo:other/widgets", INPUT_HASH, now=T0 + 2)


def test_ttl_limits(keys, authority, issued_credential_envelope):
    sidecar = AgentSidecar(keys.instance, max_proof_ttl=10)
    sidecar.load_credential(issued_credential_envelope, authority.trust_store, now=T0 + 1)
    with pytest.raises(TTLExceeded):
        sidecar.proof(
            "github.issue.read",
            "repo:acme/widgets",
            INPUT_HASH,
            now=T0 + 2,
            ttl=11,
        )
    with pytest.raises(TTLExceeded):
        sidecar.proof(
            "github.issue.read",
            "repo:acme/widgets",
            INPUT_HASH,
            now=T0 + 895,
            ttl=10,
        )


def test_expired_credential(keys, authority, issued_credential_envelope):
    sidecar = AgentSidecar(keys.instance)
    sidecar.load_credential(issued_credential_envelope, authority.trust_store, now=T0 + 1)
    with pytest.raises(CredentialExpired):
        sidecar.proof(
            "github.issue.read",
            "repo:acme/widgets",
            INPUT_HASH,
            now=T0 + 900,
        )


def test_private_key_is_not_exported(keys, authority, issued_credential_envelope):
    sidecar = AgentSidecar(keys.instance)
    sidecar.load_credential(issued_credential_envelope, authority.trust_store, now=T0 + 1)
    assert not hasattr(sidecar, "private_key")
    assert not hasattr(sidecar, "private_key_text")
    status = sidecar.status()
    assert "private" not in repr(status)
    assert "secret" not in repr(sidecar)


def test_rotation(keys, authority, issued_credential_envelope):
    sidecar = AgentSidecar(keys.instance)
    sidecar.load_credential(issued_credential_envelope, authority.trust_store, now=T0 + 1)
    old_kid = sidecar.kid
    request = sidecar.rotate(now=T0 + 2)
    assert request.old_kid == old_kid
    assert request.new_kid == sidecar.kid
    assert request.new_public_key == sidecar.public_key
    assert request.new_kid != old_kid
    assert sidecar.credential is None
    with pytest.raises(NoCredential):
        sidecar.proof("github.issue.read", "repo:acme/widgets", INPUT_HASH, now=T0 + 3)
