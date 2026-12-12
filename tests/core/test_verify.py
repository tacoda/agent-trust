from __future__ import annotations

import pytest

from agent_trust import crypto, merkle, models, verify
from agent_trust.core.deny import DenyReason
from agent_trust.core.errors import VerificationError

T0 = 1_786_000_000


def reason(excinfo: pytest.ExceptionInfo[VerificationError]) -> str:
    return str(excinfo.value.reason)


def make_entity_pair() -> tuple[dict, dict]:
    entity = {
        "kind": "principal",
        "id": "principal:ian@acme",
        "org": "acme",
        "status": "active",
        "version": 1,
        "ext": {},
    }
    entry = {"id": entity["id"], "entity": entity, "hash": models.entity_hash(entity)}
    return entity, entry


def make_snapshot(
    keys,
    entries: list[dict],
    *,
    version: int = 1,
    root: str | None = None,
    proofs: dict[str, list[dict]] | None = None,
    entity_count: int | None = None,
) -> tuple[dict, str]:
    ordered = sorted(entries, key=lambda entry: entry["id"])
    leaves = merkle.leaves_for([(entry["id"], entry["hash"]) for entry in ordered])
    computed_root = root or merkle.merkle_root(leaves)
    snapshot_entries = []
    for entry in ordered:
        item = {"id": entry["id"], "entity": entry["entity"], "hash": entry["hash"]}
        if proofs is not None:
            item["proof"] = proofs.get(entry["id"])
        snapshot_entries.append(item)
    payload = {
        "type": models.SNAPSHOT_TYPE,
        "registry_id": "registry:acme",
        "version": version,
        "prev_version": version - 1,
        "prev_root": merkle.EMPTY_ROOT,
        "issued_at": T0,
        "expires_at": T0 + 60,
        "entity_count": entity_count if entity_count is not None else len(ordered),
        "entities": snapshot_entries,
        "merkle_root": computed_root,
        "event_seq": version,
        "event_hash": "sha256:" + "22" * 32,
    }
    return crypto.sign(payload, models.SNAPSHOT_TYPE, keys.registry), computed_root


def test_credential_valid(keys, issuer_store, credential_envelope):
    value = verify.credential(credential_envelope, issuer_store, now=T0 + 1)
    assert value.sub.account == "account:deploy-bot"
    assert value.attestation is models.AttestationStrength.LAUNCHER


def test_credential_expired(keys, issuer_store, credential_envelope):
    with pytest.raises(VerificationError) as excinfo:
        verify.credential(credential_envelope, issuer_store, now=T0 + 900)
    assert reason(excinfo) == DenyReason.CREDENTIAL_EXPIRED


def test_credential_not_yet_valid(issuer_store, credential_envelope):
    with pytest.raises(VerificationError) as excinfo:
        verify.credential(credential_envelope, issuer_store, now=T0 - 1)
    assert reason(excinfo) == DenyReason.CREDENTIAL_NOT_YET_VALID


def test_credential_skew(issuer_store, credential_envelope):
    value = verify.credential(credential_envelope, issuer_store, now=T0 - 1, skew=5)
    assert value.iat == T0


def test_credential_untrusted(keys, credential_envelope):
    with pytest.raises(crypto.UntrustedKeyError):
        verify.credential(
            credential_envelope,
            crypto.TrustStore.from_public_keys(keys.attacker.public_text),
            now=T0 + 1,
        )


def test_snapshot_full_valid(keys, registry_store):
    _, entry = make_entity_pair()
    envelope, root = make_snapshot(keys, [entry])
    value = verify.snapshot(envelope, registry_store, now=T0 + 1)
    assert value.version == 1
    assert value.merkle_root == root


def test_snapshot_partial_valid(keys, registry_store):
    _, first = make_entity_pair()
    second_entity = {
        "kind": "principal",
        "id": "principal:zoe@acme",
        "org": "acme",
        "status": "active",
        "version": 1,
        "ext": {},
    }
    second = {
        "id": second_entity["id"],
        "entity": second_entity,
        "hash": models.entity_hash(second_entity),
    }
    entries = [first, second]
    leaves = merkle.leaves_for(
        [(entry["id"], entry["hash"]) for entry in sorted(entries, key=lambda e: e["id"])]
    )
    root = merkle.merkle_root(leaves)
    ordered = sorted(entries, key=lambda entry: entry["id"])
    proofs = {
        entry["id"]: [
            {"side": step.side, "hash": step.hash} for step in merkle.merkle_proof(leaves, index)
        ]
        for index, entry in enumerate(ordered)
    }
    envelope, _ = make_snapshot(keys, entries, root=root, proofs=proofs)
    value = verify.snapshot(envelope, registry_store, now=T0 + 1)
    assert len(value.entities) == 2
    assert value.entity_count == 2


def test_snapshot_rollback(keys, registry_store):
    _, entry = make_entity_pair()
    envelope, root = make_snapshot(keys, [entry], version=1)
    with pytest.raises(VerificationError) as excinfo:
        verify.snapshot(
            envelope,
            registry_store,
            now=T0 + 1,
            last_seen=verify.SeenSnapshot("registry:acme", 2, root),
        )
    assert reason(excinfo) == DenyReason.REGISTRY_ROLLBACK


def test_snapshot_equivocation(keys, registry_store):
    _, entry = make_entity_pair()
    envelope, _ = make_snapshot(keys, [entry], version=1)
    with pytest.raises(VerificationError) as excinfo:
        verify.snapshot(
            envelope,
            registry_store,
            now=T0 + 1,
            last_seen=verify.SeenSnapshot("registry:acme", 1, "sha256:" + "00" * 32),
        )
    assert reason(excinfo) == DenyReason.REGISTRY_EQUIVOCATION


def test_snapshot_entity_hash_mismatch(keys, registry_store):
    _, entry = make_entity_pair()
    bad_entry = dict(entry)
    bad_entry["hash"] = "sha256:" + "00" * 32
    leaves = merkle.leaves_for([(bad_entry["id"], bad_entry["hash"])])
    envelope, _ = make_snapshot(keys, [bad_entry], root=merkle.merkle_root(leaves))
    with pytest.raises(VerificationError) as excinfo:
        verify.snapshot(envelope, registry_store, now=T0 + 1)
    assert reason(excinfo) == DenyReason.ENTITY_HASH_MISMATCH


def test_snapshot_root_mismatch(keys, registry_store):
    _, entry = make_entity_pair()
    envelope, _ = make_snapshot(keys, [entry], root="sha256:" + "00" * 32)
    with pytest.raises(VerificationError) as excinfo:
        verify.snapshot(envelope, registry_store, now=T0 + 1)
    assert reason(excinfo) == DenyReason.MERKLE_ROOT_MISMATCH


def test_snapshot_wrong_registry_key(keys, registry_store):
    _, entry = make_entity_pair()
    payload = {
        "type": models.SNAPSHOT_TYPE,
        "registry_id": "registry:acme",
        "version": 1,
        "prev_version": 0,
        "prev_root": merkle.EMPTY_ROOT,
        "issued_at": T0,
        "expires_at": T0 + 60,
        "entity_count": 1,
        "entities": [entry],
        "merkle_root": merkle.merkle_root(merkle.leaves_for([(entry["id"], entry["hash"])])),
        "event_seq": 1,
        "event_hash": "sha256:" + "22" * 32,
    }
    envelope = crypto.sign(payload, models.SNAPSHOT_TYPE, keys.issuer)
    with pytest.raises(VerificationError) as excinfo:
        verify.snapshot(envelope, registry_store, now=T0 + 1)
    assert reason(excinfo) == DenyReason.REGISTRY_SIGNATURE_INVALID


def test_proof_valid(keys, credential_payload):
    request = {
        "action": "github.issue.read",
        "resource": "repo:acme/widgets",
        "input_hash": "sha256:" + "55" * 32,
    }
    payload = {
        "type": models.PROOF_TYPE,
        "credential_hash": models.credential_hash(credential_payload),
        "action": request["action"],
        "resource": request["resource"],
        "input_hash": request["input_hash"],
        "nonce": "nonce-proof-0001",
        "iat": T0 + 1,
        "exp": T0 + 31,
        "ext": {},
    }
    envelope = crypto.sign(payload, models.PROOF_TYPE, keys.instance)
    value = verify.proof(envelope, credential=credential_payload, request=request, now=T0 + 2)
    assert value.credential_hash == payload["credential_hash"]


def test_proof_binding_mismatch(keys, credential_payload):
    request = {
        "action": "github.issue.read",
        "resource": "repo:acme/widgets",
        "input_hash": "sha256:" + "55" * 32,
    }
    payload = {
        "type": models.PROOF_TYPE,
        "credential_hash": models.credential_hash(credential_payload),
        "action": request["action"],
        "resource": request["resource"],
        "input_hash": request["input_hash"],
        "nonce": "nonce-proof-0001",
        "iat": T0 + 1,
        "exp": T0 + 31,
        "ext": {},
    }
    envelope = crypto.sign(payload, models.PROOF_TYPE, keys.instance)
    with pytest.raises(VerificationError) as excinfo:
        verify.proof(
            envelope,
            credential=credential_payload,
            request={**request, "resource": "repo:acme/other"},
            now=T0 + 2,
        )
    assert reason(excinfo) == DenyReason.PROOF_BINDING_MISMATCH


def test_proof_wrong_key(keys, credential_payload):
    request = {
        "action": "github.issue.read",
        "resource": "repo:acme/widgets",
        "input_hash": "sha256:" + "55" * 32,
    }
    payload = {
        "type": models.PROOF_TYPE,
        "credential_hash": models.credential_hash(credential_payload),
        "action": request["action"],
        "resource": request["resource"],
        "input_hash": request["input_hash"],
        "nonce": "nonce-proof-0001",
        "iat": T0 + 1,
        "exp": T0 + 31,
        "ext": {},
    }
    envelope = crypto.sign(payload, models.PROOF_TYPE, keys.attacker)
    with pytest.raises(VerificationError) as excinfo:
        verify.proof(envelope, credential=credential_payload, request=request, now=T0 + 2)
    assert reason(excinfo) == DenyReason.PROOF_KEY_MISMATCH


def grant_payload(**overrides) -> dict:
    payload = {
        "type": models.GRANT_TYPE,
        "id": "grant:parent",
        "account": "account:parent-bot",
        "scope": {
            "capabilities": [{"action": "github.issue.read", "resource": "repo:acme/**"}],
            "constraints": {"tokens": 1000},
        },
        "budget": {"tokens": 1000},
        "delegation_depth": 2,
        "parent": None,
        "delegable_to": ["account:child-bot"],
        "min_registry_version": 1,
        "iat": T0,
        "exp": T0 + 3600,
        "nonce": "nonce-grant-parent",
        "ext": {},
    }
    payload.update(overrides)
    return payload


def child_payload(parent: dict, **overrides) -> dict:
    payload = {
        "type": models.GRANT_TYPE,
        "id": "grant:child",
        "account": "account:child-bot",
        "scope": {
            "capabilities": [{"action": "github.issue.read", "resource": "repo:acme/*"}],
            "constraints": {"tokens": 500},
        },
        "budget": {"tokens": 500},
        "delegation_depth": 1,
        "parent": parent["id"],
        "delegable_to": [],
        "min_registry_version": 1,
        "iat": T0 + 1,
        "exp": T0 + 3000,
        "nonce": "nonce-grant-child-1",
        "ext": {},
    }
    payload.update(overrides)
    return payload


def test_delegation_valid():
    parent = models.GrantPayload.model_validate(grant_payload())
    child = models.GrantPayload.model_validate(child_payload(grant_payload()))
    assert verify.delegation(child, parent, now=T0 + 2) is child


def test_delegation_scope_widen():
    parent = models.GrantPayload.model_validate(grant_payload())
    child = models.GrantPayload.model_validate(
        child_payload(
            grant_payload(),
            scope={
                "capabilities": [{"action": "github.issue.read", "resource": "repo:**"}],
                "constraints": {"tokens": 500},
            },
        )
    )
    with pytest.raises(VerificationError) as excinfo:
        verify.delegation(child, parent, now=T0 + 2)
    assert reason(excinfo) == DenyReason.SCOPE_WIDEN_DENIED


def test_delegation_depth():
    parent = models.GrantPayload.model_validate(grant_payload())
    child = models.GrantPayload.model_validate(child_payload(grant_payload(), delegation_depth=2))
    with pytest.raises(VerificationError) as excinfo:
        verify.delegation(child, parent, now=T0 + 2)
    assert reason(excinfo) == DenyReason.DELEGATION_DEPTH_EXCEEDED


def test_delegation_expiry():
    parent = models.GrantPayload.model_validate(grant_payload())
    child = models.GrantPayload.model_validate(child_payload(grant_payload(), exp=T0 + 3601))
    with pytest.raises(VerificationError) as excinfo:
        verify.delegation(child, parent, now=T0 + 2)
    assert reason(excinfo) == DenyReason.DELEGATION_EXPIRY_EXCEEDED


def test_receipt(keys, gate_store, credential_payload):
    payload = {
        "type": models.RECEIPT_TYPE,
        "id": "receipt:01",
        "decision": "allow",
        "reason": "allowed",
        "credential_hash": models.credential_hash(credential_payload),
        "account": "account:deploy-bot",
        "action": "github.issue.read",
        "resource": "repo:acme/widgets",
        "input_hash": "sha256:" + "55" * 32,
        "registry_id": "registry:acme",
        "registry_version": 1,
        "merkle_root": "sha256:" + "66" * 32,
        "at": T0 + 2,
        "gate": "gate:acme",
        "claims": {},
        "ext": {},
    }
    envelope = crypto.sign(payload, models.RECEIPT_TYPE, keys.gate)
    assert verify.receipt(envelope, gate_store, now=T0 + 3).decision == "allow"


def test_object_state(keys):
    payload = {
        "type": models.OBJECT_STATE_TYPE,
        "object": "github:acme/widgets",
        "state": "active",
        "attributes": {},
        "source": "github",
        "issued_at": T0,
        "expires_at": T0 + 60,
    }
    envelope = crypto.sign(payload, models.OBJECT_STATE_TYPE, keys.connect)
    store = crypto.TrustStore.from_public_keys(keys.connect.public_text)
    assert verify.object_state(envelope, store, now=T0 + 1).state == "active"


def test_attestation(keys):
    payload = {
        "type": models.ATTESTATION_TYPE,
        "definition_digest": "sha256:" + "ab" * 32,
        "environment_digest": "sha256:" + "cd" * 32,
        "instance": "instance:run-01",
        "launcher": "launcher:open-refinery",
        "measured_at": T0,
        "strength": "launcher",
    }
    envelope = crypto.sign(payload, models.ATTESTATION_TYPE, keys.attest)
    store = crypto.TrustStore.from_public_keys(keys.attest.public_text)
    assert verify.attestation(
        envelope, store, minimum=models.AttestationStrength.LAUNCHER, now=T0 + 1
    )
    with pytest.raises(VerificationError) as excinfo:
        verify.attestation(envelope, store, minimum=models.AttestationStrength.PLATFORM, now=T0 + 1)
    assert reason(excinfo) == DenyReason.ATTESTATION_TOO_WEAK


def test_snapshot_entity(keys, registry_store):
    _, entry = make_entity_pair()
    envelope, _ = make_snapshot(keys, [entry])
    snapshot = verify.snapshot(envelope, registry_store, now=T0 + 1)
    entity = verify.snapshot_entity(snapshot, "principal:ian@acme")
    assert entity.kind == "principal"
    with pytest.raises(VerificationError) as excinfo:
        verify.snapshot_entity(snapshot, "principal:missing")
    assert reason(excinfo) == DenyReason.ENTITY_NOT_FOUND
