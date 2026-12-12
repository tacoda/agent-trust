from __future__ import annotations

import pytest

from agent_trust.core.deny import DenyReason
from agent_trust.core.errors import VerificationError
from agent_trust.core.verify import SeenSnapshot
from agent_trust.gate.state import GateStateStore

ROOT = "sha256:" + "ab" * 32
OTHER = "sha256:" + "cd" * 32


def test_nonce_is_persistent_and_single_use(tmp_path):
    path = tmp_path / "gate.db"
    store = GateStateStore(path)
    assert store.consume_nonce("nonce-1", expires_at=100, now=10)
    store.close()

    reopened = GateStateStore(path)
    assert not reopened.consume_nonce("nonce-1", expires_at=100, now=20)
    reopened.close()


def test_expired_nonce_is_reusable(tmp_path):
    store = GateStateStore(tmp_path / "gate.db")
    assert store.consume_nonce("nonce-1", expires_at=10, now=10)
    assert store.consume_nonce("nonce-1", expires_at=100, now=11)
    store.close()


def test_last_seen_persists_and_advances(tmp_path):
    path = tmp_path / "gate.db"
    store = GateStateStore(path)
    store.set_last_seen(SeenSnapshot("registry:acme", 2, ROOT))
    store.close()

    reopened = GateStateStore(path)
    assert reopened.last_seen("registry:acme") == SeenSnapshot("registry:acme", 2, ROOT)
    reopened.set_last_seen(SeenSnapshot("registry:acme", 3, OTHER))
    assert reopened.last_seen("registry:acme").version == 3
    reopened.close()


def test_last_seen_rejects_rollback(tmp_path):
    store = GateStateStore(tmp_path / "gate.db")
    store.set_last_seen(SeenSnapshot("registry:acme", 2, ROOT))
    with pytest.raises(VerificationError) as exc:
        store.set_last_seen(SeenSnapshot("registry:acme", 1, OTHER))
    assert exc.value.reason == DenyReason.REGISTRY_ROLLBACK
    store.close()


def test_last_seen_rejects_equivocation(tmp_path):
    store = GateStateStore(tmp_path / "gate.db")
    store.set_last_seen(SeenSnapshot("registry:acme", 2, ROOT))
    with pytest.raises(VerificationError) as exc:
        store.set_last_seen(SeenSnapshot("registry:acme", 2, OTHER))
    assert exc.value.reason == DenyReason.REGISTRY_EQUIVOCATION
    store.close()
