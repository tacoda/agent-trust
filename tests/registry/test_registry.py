from __future__ import annotations

import pytest

from agent_trust import verify
from agent_trust.core.deny import DenyReason
from agent_trust.core.errors import VerificationError
from agent_trust.registry import (
    ActorNotAllowed,
    Conflict,
    IdempotencyConflict,
    InvalidTransition,
    NotFound,
    ScopeWiden,
    SnapshotTooOld,
    VersionConflict,
)

T0 = 1_786_000_000


def test_register_and_read(registry, directory):
    assert registry.get("principal:ian@acme")["kind"] == "principal"
    assert registry.get("account:deploy-bot")["kind"] == "account"
    assert len(registry.list()) == 5
    assert len(registry.list("account")) == 2
    with pytest.raises(NotFound):
        registry.get("principal:missing")


def test_agent_actor_is_rejected(registry):
    with pytest.raises(ActorNotAllowed):
        registry.register(
            {
                "kind": "principal",
                "id": "principal:bot",
                "org": "acme",
                "status": "active",
                "version": 0,
                "ext": {},
            },
            actor="account:deploy-bot",
            now=T0,
        )


def test_duplicate_register_is_conflict(registry, directory):
    with pytest.raises(Conflict):
        registry.register(directory["principal"], actor="operator:test", now=T0)


def test_register_forces_version_one(registry):
    entity = registry.register(
        {
            "kind": "principal",
            "id": "principal:new",
            "org": "acme",
            "status": "active",
            "version": 99,
            "ext": {},
        },
        actor="operator:test",
        now=T0,
    )
    assert entity["version"] == 1


def test_register_is_idempotent(registry):
    entity = {
        "kind": "principal",
        "id": "principal:new",
        "org": "acme",
        "status": "active",
        "version": 0,
        "ext": {},
    }
    first = registry.register(entity, actor="operator:test", now=T0, idempotency_key="register-new")
    second = registry.register(
        entity, actor="operator:test", now=T0 + 1, idempotency_key="register-new"
    )
    assert first == second
    with pytest.raises(IdempotencyConflict):
        registry.register(
            {**entity, "org": "other"},
            actor="operator:test",
            now=T0 + 2,
            idempotency_key="register-new",
        )


def test_transfer_revokes_active_grants(registry, authority, directory):
    grant = authority.issue_grant(
        "account:deploy-bot",
        {
            "capabilities": [
                {"action": "github.issue.read", "resource": "repo:acme/**"},
            ],
            "constraints": {"tokens": 1000},
        },
        now=T0,
        budget={"tokens": 1000},
        delegation_depth=2,
    )
    grant_id = grant["payload"]["id"]
    assert registry.get(grant_id)["status"] == "active"

    registry.register(
        {
            "kind": "principal",
            "id": "principal:new@acme",
            "org": "acme",
            "status": "active",
            "version": 0,
            "ext": {},
        },
        actor="operator:test",
        now=T0,
    )
    account = registry.transfer(
        "account:deploy-bot",
        "principal:new@acme",
        actor="operator:test",
        now=T0 + 1,
    )
    assert account["principal_id"] == "principal:new@acme"
    assert account["version"] == 2
    assert registry.get(grant_id)["status"] == "revoked"


def test_narrow_and_widen(registry, authority, directory):
    grant = authority.issue_grant(
        "account:deploy-bot",
        {
            "capabilities": [
                {"action": "github.issue.read", "resource": "repo:acme/**"},
            ],
            "constraints": {"tokens": 1000},
        },
        now=T0,
        budget={"tokens": 1000},
        delegation_depth=2,
    )
    grant_id = grant["payload"]["id"]
    narrowed = registry.narrow(
        grant_id,
        {
            "capabilities": [
                {"action": "github.issue.read", "resource": "repo:acme/widgets"},
            ],
            "constraints": {"tokens": 100},
        },
        actor="operator:test",
        now=T0 + 1,
    )
    assert narrowed["status"] == "narrowed"
    assert narrowed["scope"]["constraints"] == {"tokens": 100}
    with pytest.raises(ScopeWiden):
        registry.narrow(
            grant_id,
            {
                "capabilities": [
                    {"action": "github.issue.read", "resource": "repo:**"},
                ],
                "constraints": {"tokens": 100},
            },
            actor="operator:test",
            now=T0 + 2,
        )


def test_transitions(registry, directory):
    suspended = registry.suspend("account:deploy-bot", actor="operator:test", now=T0)
    assert suspended["status"] == "suspended"
    with pytest.raises(InvalidTransition):
        registry.suspend("account:deploy-bot", actor="operator:test", now=T0 + 1)
    revoked = registry.revoke("account:deploy-bot", actor="operator:test", now=T0 + 2)
    assert revoked["status"] == "revoked"
    with pytest.raises(InvalidTransition):
        registry.revoke("account:deploy-bot", actor="operator:test", now=T0 + 3)
    deprecated = registry.deprecate("definition:deploy-bot@1", actor="operator:test", now=T0)
    assert deprecated["status"] == "deprecated"
    retired = registry.retire("definition:deploy-bot@1", actor="operator:test", now=T0 + 1)
    assert retired["status"] == "retired"


def test_expected_version(registry, directory):
    with pytest.raises(VersionConflict):
        registry.suspend(
            "account:deploy-bot",
            actor="operator:test",
            now=T0,
            expected_version=99,
        )


def test_snapshot_full(registry, directory):
    envelope, snapshot = registry.read_snapshot(now=T0 + 1)
    assert snapshot.registry_id == "registry:acme"
    assert snapshot.version == 5
    assert snapshot.entity_count == 5
    assert len(snapshot.entities) == 5
    assert all(entry.proof is None for entry in snapshot.entities)
    # The snapshot verifies against the registry key.
    verified = verify.snapshot(envelope, registry.trust_store, now=T0 + 1, min_version=5)
    assert verified.version == 5


def test_snapshot_partial_proofs(registry, directory):
    envelope, snapshot = registry.read_snapshot(
        ["account:deploy-bot", "definition:deploy-bot@1"], now=T0 + 1
    )
    assert snapshot.entity_count == 5
    assert len(snapshot.entities) == 2
    assert all(entry.proof for entry in snapshot.entities)
    verified = verify.snapshot(envelope, registry.trust_store, now=T0 + 1)
    assert len(verified.entities) == 2


def test_snapshot_min_version(registry, directory):
    with pytest.raises(SnapshotTooOld):
        registry.snapshot(now=T0, min_version=99)


def test_snapshot_rollback(registry, directory):
    first_envelope, first_snapshot = registry.read_snapshot(now=T0 + 1)
    registry.suspend("account:deploy-bot", actor="operator:test", now=T0 + 2)
    second_envelope, second_snapshot = registry.read_snapshot(now=T0 + 3)
    assert second_snapshot.version > first_snapshot.version
    with pytest.raises(VerificationError) as excinfo:
        verify.snapshot(
            first_envelope,
            registry.trust_store,
            now=T0 + 4,
            last_seen=verify.SeenSnapshot.from_snapshot(second_snapshot),
        )
    assert str(excinfo.value.reason) == DenyReason.REGISTRY_ROLLBACK
    verify.snapshot(
        second_envelope,
        registry.trust_store,
        now=T0 + 4,
        last_seen=verify.SeenSnapshot.from_snapshot(second_snapshot),
    )


def test_two_state_drift(registry, authority, directory):
    grant = authority.issue_grant(
        "account:deploy-bot",
        {
            "capabilities": [
                {"action": "github.issue.read", "resource": "repo:acme/**"},
            ],
            "constraints": {"tokens": 1000},
        },
        now=T0,
        budget={"tokens": 1000},
        delegation_depth=2,
    )
    grant_id = grant["payload"]["id"]
    old_envelope, _ = registry.read_snapshot([grant_id], now=T0 + 1)
    registry.narrow(
        grant_id,
        {
            "capabilities": [
                {"action": "github.issue.read", "resource": "repo:acme/widgets"},
            ],
            "constraints": {"tokens": 100},
        },
        actor="operator:test",
        now=T0 + 2,
    )
    new_envelope, new_snapshot = registry.read_snapshot([grant_id], now=T0 + 3)
    assert new_snapshot.entities[0].entity["status"] == "narrowed"
    with pytest.raises(VerificationError) as excinfo:
        verify.snapshot(
            old_envelope,
            registry.trust_store,
            now=T0 + 4,
            last_seen=verify.SeenSnapshot.from_snapshot(new_snapshot),
        )
    assert str(excinfo.value.reason) == DenyReason.REGISTRY_ROLLBACK
    verify.snapshot(
        new_envelope,
        registry.trust_store,
        now=T0 + 4,
        last_seen=verify.SeenSnapshot.from_snapshot(new_snapshot),
    )
