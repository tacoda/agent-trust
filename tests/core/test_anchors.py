from __future__ import annotations

import copy

import pytest

from agent_trust import crypto
from agent_trust.core import anchors, models, verify
from agent_trust.core.deny import DenyReason
from agent_trust.core.errors import AgentTrustError

T0 = 1_786_000_000


def make_anchor_set():
    root = crypto.generate_keypair("ML-DSA-65")
    current = crypto.generate_keypair("ML-DSA-65")
    successor = crypto.generate_keypair("ML-DSA-87")
    retired = crypto.generate_keypair("ML-DSA-65")
    entries = [
        {
            "kid": current.kid,
            "public_key": current.public_text,
            "not_before": T0 - 100,
            "not_after": T0 + 100,
        },
        {
            "kid": successor.kid,
            "public_key": successor.public_text,
            "not_before": T0 - 100,
        },
        {
            "kid": retired.kid,
            "public_key": retired.public_text,
            "not_after": T0 - 1,
            "revoked": True,
        },
    ]
    envelope = anchors.sign("authority:acme", entries, root, issued_at=T0)
    return root, current, successor, retired, envelope


def test_anchor_set_verifies_and_builds_active_store():
    root, current, successor, retired, envelope = make_anchor_set()
    value = verify.trust_anchor_set(
        envelope,
        crypto.TrustStore.from_public_key(root),
        now=T0 + 1,
        expected_issuer="authority:acme",
    )
    assert value.issuer == "authority:acme"
    active = anchors.active_anchors(value, now=T0 + 1)
    assert {anchor.kid for anchor in active} == {current.kid, successor.kid}
    store = anchors.trust_store(value, now=T0 + 1)
    assert current.kid in store
    assert successor.kid in store
    assert retired.kid not in store


def test_anchor_set_rejects_tampering():
    root, _current, _successor, _retired, envelope = make_anchor_set()
    tampered = copy.deepcopy(envelope)
    tampered["payload"]["anchors"][0]["not_after"] = T0 + 999
    with pytest.raises(AgentTrustError) as exc:
        verify.trust_anchor_set(
            tampered,
            crypto.TrustStore.from_public_key(root),
            now=T0 + 1,
        )
    assert exc.value.reason == DenyReason.SIGNATURE_INVALID


def test_anchor_set_rejects_wrong_issuer():
    root, _current, _successor, _retired, envelope = make_anchor_set()
    with pytest.raises(AgentTrustError) as exc:
        verify.trust_anchor_set(
            envelope,
            crypto.TrustStore.from_public_key(root),
            now=T0 + 1,
            expected_issuer="authority:other",
        )
    assert exc.value.reason == DenyReason.TRUST_ANCHOR_SET_INVALID


def test_anchor_model_rejects_mismatched_kid():
    key = crypto.generate_keypair("ML-DSA-65")
    with pytest.raises(ValueError):
        models.AnchorEntry(
            kid="ml-dsa-65:" + "a" * 43,
            public_key=key.public_text,
        )
