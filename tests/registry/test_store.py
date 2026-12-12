from __future__ import annotations

import pytest

from agent_trust import models
from agent_trust.registry import IdempotencyConflict, RegistryError, Store

T0 = 1_786_000_000


def principal() -> dict:
    return {
        "kind": "principal",
        "id": "principal:ian@acme",
        "org": "acme",
        "status": "active",
        "version": 1,
        "ext": {},
    }


def test_store_entity_roundtrip():
    store = Store(":memory:")
    store.initialize("registry:acme")
    entity = principal()
    store.put_entity(entity, now=T0)
    assert store.entity(entity["id"]) == entity
    assert store.entities("principal") == [entity]
    assert store.entity_count() == 1
    store.close()


def test_event_chain():
    store = Store(":memory:")
    store.initialize("registry:acme")
    first = store.append_event(
        entity="principal:ian@acme",
        operation="register",
        before_hash=None,
        after_hash=models.entity_hash(principal()),
        actor="operator:test",
        at=T0,
    )
    second = store.append_event(
        entity="principal:ian@acme",
        operation="suspend",
        before_hash=first["after_hash"],
        after_hash="sha256:" + "11" * 32,
        actor="operator:test",
        at=T0 + 1,
    )
    assert first["seq"] == 1
    assert first["prev_hash"] is None
    assert second["seq"] == 2
    assert second["prev_hash"] == first["hash"]
    assert store.version == 2
    assert [event["seq"] for event in store.events()] == [1, 2]
    assert [event["seq"] for event in store.events(since=1)] == [2]
    store.close()


def test_idempotency():
    store = Store(":memory:")
    store.initialize("registry:acme")
    assert store.idempotency_lookup("key", "hash") is None
    store.idempotency_store("key", "hash", {"ok": True}, now=T0)
    assert store.idempotency_lookup("key", "hash") == {"ok": True}
    with pytest.raises(IdempotencyConflict):
        store.idempotency_lookup("key", "other")
    store.close()


def test_transaction_rolls_back():
    store = Store(":memory:")
    store.initialize("registry:acme")
    with pytest.raises(RuntimeError), store.transaction():
        store.put_entity(principal(), now=T0)
        raise RuntimeError("boom")
    assert store.entity("principal:ian@acme") is None
    store.close()


def test_registry_id_is_bound():
    store = Store(":memory:")
    store.initialize("registry:acme")
    with pytest.raises(RegistryError):
        store.initialize("registry:other")
    store.close()
