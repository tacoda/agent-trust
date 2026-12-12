from __future__ import annotations

import pytest
from pydantic import ValidationError

from agent_trust import canonical, crypto, models


def principal() -> dict:
    return {
        "kind": "principal",
        "id": "principal:ian@acme",
        "org": "acme",
        "status": "active",
        "version": 1,
        "ext": {},
    }


def account() -> dict:
    return {
        "kind": "account",
        "id": "account:deploy-bot",
        "principal_id": "principal:ian@acme",
        "handle": "deploy-bot@open-refinery.agent",
        "scope_ceiling": {
            "capabilities": [{"action": "github.issue.read", "resource": "repo:acme/**"}],
            "constraints": {"tokens": 1000},
        },
        "status": "active",
        "version": 1,
        "ext": {},
    }


def definition() -> dict:
    return {
        "kind": "definition",
        "id": "definition:deploy-bot@1",
        "account_id": "account:deploy-bot",
        "name": "deploy-bot",
        "harness": "open-refinery",
        "revision": 1,
        "digest": "sha256:" + "ab" * 32,
        "status": "published",
        "version": 1,
        "ext": {},
    }


def grant() -> dict:
    return {
        "kind": "grant",
        "id": "grant:g1",
        "account_id": "account:deploy-bot",
        "scope": {
            "capabilities": [{"action": "github.issue.read", "resource": "repo:acme/**"}],
            "constraints": {"tokens": 1000},
        },
        "budget": {"tokens": 1000},
        "delegation_depth": 2,
        "parent_id": None,
        "delegable_to": ["account:child-bot"],
        "iat": 1_786_000_000,
        "exp": 1_786_003_600,
        "min_registry_version": 1,
        "status": "active",
        "version": 1,
        "ext": {},
    }


def test_entity_roundtrip():
    for payload in (principal(), account(), definition(), grant()):
        entity = models.parse_entity(payload)
        assert entity.model_dump(mode="json") == payload
        assert models.entity_hash(entity) == models.entity_hash(payload)


def test_entity_requires_discriminator():
    payload = principal()
    payload.pop("kind")
    with pytest.raises(models.ModelError):
        models.parse_entity(payload)


def test_entity_rejects_unknown_fields():
    payload = principal()
    payload["unknown"] = True
    with pytest.raises(models.ModelError):
        models.parse_entity(payload)


def test_scope_is_serialized_as_json():
    account_value = models.Account.model_validate(account())
    dumped = account_value.model_dump(mode="json")
    assert dumped["scope_ceiling"] == {
        "capabilities": [{"action": "github.issue.read", "resource": "repo:acme/**"}],
        "constraints": {"tokens": 1000},
    }
    assert canonical.decode(canonical.encode(dumped)) == dumped


def test_attestation_accepts_string():
    instance = models.Instance(
        id="instance:run-01",
        definition_id="definition:deploy-bot@1",
        key=crypto.generate_keypair("ML-DSA-65").public_text,
        launched_at=1,
        expires_at=2,
        attestation="launcher",
        status="active",
        version=1,
    )
    assert instance.attestation is models.AttestationStrength.LAUNCHER


def test_attestation_rank():
    assert models.AttestationStrength.SELF.rank < models.AttestationStrength.LAUNCHER.rank
    assert models.AttestationStrength.LAUNCHER.rank < models.AttestationStrength.PLATFORM.rank
    assert models.AttestationStrength.PLATFORM.rank < models.AttestationStrength.HARDWARE.rank


@pytest.mark.parametrize(
    "payload",
    [
        {**principal(), "id": "not-an-id"},
        {**principal(), "version": -1},
        {**definition(), "digest": "sha256:short"},
        {**account(), "handle": "nohandle"},
        {**grant(), "delegation_depth": -1},
        {**grant(), "budget": {"tokens": -1}},
        {**grant(), "delegable_to": ["account:a", "account:a"]},
    ],
)
def test_invalid_entities(payload):
    with pytest.raises(models.ModelError):
        models.parse_entity(payload)


def test_credential_requires_positive_window(credential_payload):
    payload = dict(credential_payload)
    payload["exp"] = payload["iat"]
    with pytest.raises(ValidationError):
        models.CredentialPayload.model_validate(payload)


def test_grant_requires_positive_window():
    payload = {
        "type": "agent-trust.grant.v1",
        "id": "grant:g1",
        "account": "account:a",
        "scope": {"capabilities": []},
        "budget": {},
        "delegation_depth": 0,
        "parent": None,
        "delegable_to": [],
        "min_registry_version": None,
        "iat": 10,
        "exp": 10,
        "nonce": "nonce-grant-1",
        "ext": {},
    }
    with pytest.raises(ValidationError):
        models.GrantPayload.model_validate(payload)


def test_snapshot_requires_sorted_unique_entities():
    entity = principal()
    entry = {"id": entity["id"], "entity": entity, "hash": models.entity_hash(entity)}
    with pytest.raises(ValidationError):
        models.Snapshot(
            registry_id="registry:acme",
            version=1,
            prev_version=0,
            prev_root="sha256:" + "00" * 32,
            issued_at=1,
            expires_at=2,
            entity_count=2,
            entities=[entry, entry],
            merkle_root="sha256:" + "11" * 32,
            event_seq=1,
            event_hash="sha256:" + "22" * 32,
        )


def test_snapshot_prev_fields_are_paired():
    with pytest.raises(ValidationError):
        models.Snapshot(
            registry_id="registry:acme",
            version=1,
            prev_version=0,
            prev_root=None,
            issued_at=1,
            expires_at=2,
            entity_count=0,
            entities=[],
            merkle_root="sha256:" + "11" * 32,
            event_seq=1,
            event_hash="sha256:" + "22" * 32,
        )


def test_credential_hash_is_stable(credential_payload):
    assert models.credential_hash(credential_payload) == models.credential_hash(
        dict(credential_payload)
    )
    changed = dict(credential_payload)
    changed["nonce"] = "nonce-credential-02"
    assert models.credential_hash(changed) != models.credential_hash(credential_payload)


def test_to_payload_rejects_other_types():
    with pytest.raises(TypeError):
        models.to_payload(["not", "a", "payload"])
