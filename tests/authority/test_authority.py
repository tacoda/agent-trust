from __future__ import annotations

import pytest

from agent_trust import crypto, models, verify
from agent_trust.attest import AttestationAdapter
from agent_trust.authority import (
    AttestationInvalid,
    Authority,
    AuthorityConfig,
    DefinitionNotPublished,
    DelegationError,
    InactiveEntity,
    InvalidRequest,
    LocalEd25519Signer,
    ScopeDenied,
)
from agent_trust.core.deny import DenyReason
from agent_trust.core.errors import VerificationError

T0 = 1_786_000_000
SCOPE = {
    "capabilities": [{"action": "github.issue.read", "resource": "repo:acme/**"}],
    "constraints": {"tokens": 1000},
}


def test_issue_grant_registers_record(authority, registry, directory):
    envelope = authority.issue_grant(
        "account:deploy-bot",
        SCOPE,
        now=T0,
        budget={"tokens": 1000},
        delegation_depth=2,
        delegable_to=["account:child-bot"],
    )
    grant = verify.grant(envelope, authority.trust_store, now=T0 + 1)
    record = registry.get(grant.id)
    assert record["kind"] == "grant"
    assert record["status"] == "active"
    assert record["scope"] == SCOPE
    assert record["min_registry_version"] == 5


def test_authority_requires_publisher_signature(authority, registry, keys, grant_envelope):
    strict = Authority(
        LocalEd25519Signer(keys.issuer),
        registry,
        authority.registry_trust_store,
        config=AuthorityConfig(
            issuer_id="authority:acme",
            require_publisher_signature=True,
        ),
        registry_id=authority.registry_id,
        attestation_store=authority.attestation_store,
    )
    with pytest.raises(VerificationError) as exc:
        strict.issue_credential(
            account_id="account:deploy-bot",
            definition_id="definition:deploy-bot@1",
            instance_id="instance:run-01",
            grant_id=grant_envelope["payload"]["id"],
            key=keys.instance.public_text,
            now=T0,
        )
    assert exc.value.reason == DenyReason.DEFINITION_PUBLISHER_MISSING


def test_issue_credential_bindings(authority, registry, keys, directory, grant_envelope):
    credential = verify.credential(
        authority.issue_credential(
            account_id="account:deploy-bot",
            definition_id="definition:deploy-bot@1",
            instance_id="instance:run-01",
            grant_id=grant_envelope["payload"]["id"],
            key=keys.instance.public_text,
            now=T0,
        ),
        authority.trust_store,
        now=T0 + 1,
    )
    assert credential.iss == "authority:acme"
    assert credential.sub.principal == "principal:ian@acme"
    assert credential.sub.account == "account:deploy-bot"
    assert credential.sub.definition == "sha256:" + "ab" * 32
    assert credential.sub.instance == "instance:run-01"
    assert credential.key == keys.instance.public_text
    assert credential.attestation is models.AttestationStrength.LAUNCHER
    assert credential.grant == grant_envelope["payload"]["id"]
    assert credential.status == "registry:acme/accounts/deploy-bot@open-refinery.agent"


def test_scope_above_ceiling(authority, directory):
    with pytest.raises(ScopeDenied):
        authority.issue_grant(
            "account:deploy-bot",
            {
                "capabilities": [{"action": "github.issue.read", "resource": "repo:**"}],
                "constraints": {"tokens": 1000},
            },
            now=T0,
        )


def test_inactive_account_refused(authority, registry, directory):
    registry.suspend("account:deploy-bot", actor="operator:test", now=T0 + 1)
    with pytest.raises(InactiveEntity):
        authority.issue_grant("account:deploy-bot", SCOPE, now=T0 + 2)


def test_unpublished_definition_refused(authority, registry, keys, directory, grant_envelope):
    registry.deprecate("definition:deploy-bot@1", actor="operator:test", now=T0 + 1)
    with pytest.raises(DefinitionNotPublished):
        authority.issue_credential(
            account_id="account:deploy-bot",
            definition_id="definition:deploy-bot@1",
            instance_id="instance:run-01",
            grant_id=grant_envelope["payload"]["id"],
            key=keys.instance.public_text,
            now=T0 + 2,
        )


def test_inactive_grant_refused(authority, registry, keys, directory, grant_envelope):
    registry.revoke(grant_envelope["payload"]["id"], actor="operator:test", now=T0 + 1)
    with pytest.raises(InactiveEntity):
        authority.issue_credential(
            account_id="account:deploy-bot",
            definition_id="definition:deploy-bot@1",
            instance_id="instance:run-01",
            grant_id=grant_envelope["payload"]["id"],
            key=keys.instance.public_text,
            now=T0 + 2,
        )


def test_credential_key_mismatch(authority, keys, directory, grant_envelope):
    with pytest.raises(InvalidRequest):
        authority.issue_credential(
            account_id="account:deploy-bot",
            definition_id="definition:deploy-bot@1",
            instance_id="instance:run-01",
            grant_id=grant_envelope["payload"]["id"],
            key=keys.attacker.public_text,
            now=T0,
        )


def test_attestation_mismatch(authority, keys, directory, grant_envelope):
    with pytest.raises(InvalidRequest):
        authority.issue_credential(
            account_id="account:deploy-bot",
            definition_id="definition:deploy-bot@1",
            instance_id="instance:run-01",
            grant_id=grant_envelope["payload"]["id"],
            key=keys.instance.public_text,
            attestation="self",
            now=T0,
        )


def test_credential_ttl_is_capped(authority, keys, directory):
    grant = authority.issue_grant(
        "account:deploy-bot",
        SCOPE,
        now=T0,
        budget={"tokens": 1000},
        delegation_depth=2,
        ttl=100,
    )
    credential = verify.credential(
        authority.issue_credential(
            account_id="account:deploy-bot",
            definition_id="definition:deploy-bot@1",
            instance_id="instance:run-01",
            grant_id=grant["payload"]["id"],
            key=keys.instance.public_text,
            now=T0,
        ),
        authority.trust_store,
        now=T0 + 1,
    )
    assert credential.exp == T0 + 100


def test_delegation_valid(authority, directory, grant_envelope):
    child = authority.delegate_grant(
        grant_envelope["payload"]["id"],
        "account:child-bot",
        {
            "capabilities": [
                {"action": "github.issue.read", "resource": "repo:acme/*"},
            ],
            "constraints": {"tokens": 500},
        },
        now=T0 + 1,
        budget={"tokens": 500},
        delegation_depth=1,
        ttl=1000,
    )
    payload = child["payload"]
    assert payload["parent"] == grant_envelope["payload"]["id"]
    assert payload["delegation_depth"] == 1
    assert payload["exp"] == T0 + 1001


def test_delegation_widen_denied(authority, directory, grant_envelope):
    with pytest.raises(ScopeDenied):
        authority.delegate_grant(
            grant_envelope["payload"]["id"],
            "account:child-bot",
            {
                "capabilities": [
                    {"action": "github.issue.read", "resource": "repo:**"},
                ],
                "constraints": {"tokens": 500},
            },
            now=T0 + 1,
            budget={"tokens": 500},
            delegation_depth=1,
        )


def test_delegation_depth_denied(authority, directory, grant_envelope):
    with pytest.raises(DelegationError):
        authority.delegate_grant(
            grant_envelope["payload"]["id"],
            "account:child-bot",
            {
                "capabilities": [
                    {"action": "github.issue.read", "resource": "repo:acme/*"},
                ],
                "constraints": {"tokens": 500},
            },
            now=T0 + 1,
            budget={"tokens": 500},
            delegation_depth=2,
        )


def test_delegation_expiry_denied(authority, directory, grant_envelope):
    with pytest.raises(DelegationError):
        authority.delegate_grant(
            grant_envelope["payload"]["id"],
            "account:child-bot",
            {
                "capabilities": [
                    {"action": "github.issue.read", "resource": "repo:acme/*"},
                ],
                "constraints": {"tokens": 500},
            },
            now=T0 + 1,
            budget={"tokens": 500},
            delegation_depth=1,
            ttl=5000,
        )


def test_delegation_not_delegable(authority, directory):
    parent = authority.issue_grant(
        "account:deploy-bot",
        SCOPE,
        now=T0,
        budget={"tokens": 1000},
        delegation_depth=2,
        delegable_to=[],
    )
    with pytest.raises(DelegationError):
        authority.delegate_grant(
            parent["payload"]["id"],
            "account:child-bot",
            {
                "capabilities": [
                    {"action": "github.issue.read", "resource": "repo:acme/*"},
                ],
                "constraints": {"tokens": 500},
            },
            now=T0 + 1,
            budget={"tokens": 500},
            delegation_depth=1,
        )


def launcher_evidence(keys, *, digest="sha256:" + "ab" * 32, instance="instance:run-01"):
    adapter = AttestationAdapter(keys.attest, strength="launcher", launcher="launcher:test")
    return adapter.measure(digest, instance, now=T0)


def test_attestation_evidence_accepted(authority, keys, directory, grant_envelope):
    evidence = launcher_evidence(keys)
    credential = verify.credential(
        authority.issue_credential(
            account_id="account:deploy-bot",
            definition_id="definition:deploy-bot@1",
            instance_id="instance:run-01",
            grant_id=grant_envelope["payload"]["id"],
            key=keys.instance.public_text,
            now=T0,
            attestation_evidence=evidence,
        ),
        authority.trust_store,
        now=T0 + 1,
    )
    assert credential.attestation is models.AttestationStrength.LAUNCHER


def test_attestation_evidence_digest_mismatch(authority, keys, directory, grant_envelope):
    evidence = launcher_evidence(keys, digest="sha256:" + "cd" * 32)
    with pytest.raises(AttestationInvalid):
        authority.issue_credential(
            account_id="account:deploy-bot",
            definition_id="definition:deploy-bot@1",
            instance_id="instance:run-01",
            grant_id=grant_envelope["payload"]["id"],
            key=keys.instance.public_text,
            now=T0,
            attestation_evidence=evidence,
        )


def test_attestation_evidence_instance_mismatch(authority, keys, directory, grant_envelope):
    evidence = launcher_evidence(keys, instance="instance:other")
    with pytest.raises(AttestationInvalid):
        authority.issue_credential(
            account_id="account:deploy-bot",
            definition_id="definition:deploy-bot@1",
            instance_id="instance:run-01",
            grant_id=grant_envelope["payload"]["id"],
            key=keys.instance.public_text,
            now=T0,
            attestation_evidence=evidence,
        )


def test_attestation_evidence_required(keys, registry, directory, grant_envelope):
    authority = Authority(
        LocalEd25519Signer(keys.issuer),
        registry,
        registry.trust_store,
        config=AuthorityConfig(issuer_id="authority:acme", require_attestation_evidence=True),
        registry_id="registry:acme",
        attestation_store=crypto.TrustStore.from_public_keys(keys.attest.public_text),
    )
    with pytest.raises(AttestationInvalid):
        authority.issue_credential(
            account_id="account:deploy-bot",
            definition_id="definition:deploy-bot@1",
            instance_id="instance:run-01",
            grant_id=grant_envelope["payload"]["id"],
            key=keys.instance.public_text,
            now=T0,
        )


def test_self_evidence_below_launcher_minimum(keys, registry, directory, grant_envelope):
    authority = Authority(
        LocalEd25519Signer(keys.issuer),
        registry,
        registry.trust_store,
        config=AuthorityConfig(
            issuer_id="authority:acme",
            min_attestation=models.AttestationStrength.LAUNCHER,
        ),
        registry_id="registry:acme",
        attestation_store=crypto.TrustStore.from_public_keys(keys.attest.public_text),
    )
    adapter = AttestationAdapter(keys.attest, strength="self")
    evidence = adapter.measure("sha256:" + "ab" * 32, "instance:run-01", now=T0)
    with pytest.raises(VerificationError) as excinfo:
        authority.issue_credential(
            account_id="account:deploy-bot",
            definition_id="definition:deploy-bot@1",
            instance_id="instance:run-01",
            grant_id=grant_envelope["payload"]["id"],
            key=keys.instance.public_text,
            now=T0,
            attestation_evidence=evidence,
        )
    assert str(excinfo.value.reason) == DenyReason.ATTESTATION_TOO_WEAK
