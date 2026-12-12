from __future__ import annotations

import pytest

from agent_trust import crypto
from agent_trust.core import models, publisher, verify
from agent_trust.core.deny import DenyReason
from agent_trust.core.errors import AgentTrustError

DIGEST = "sha256:" + "ab" * 32


def definition_record(**overrides):
    value = {
        "kind": "definition",
        "id": "definition:deploy-bot@1",
        "account_id": "account:deploy-bot",
        "name": "deploy-bot",
        "harness": "open-refinery",
        "revision": 1,
        "digest": DIGEST,
        "status": "published",
        "version": 0,
        "ext": {},
    }
    value.update(overrides)
    return value


def test_publisher_signature_verifies_with_embedded_key():
    key = crypto.generate_keypair("ML-DSA-65")
    record = publisher.record(definition_record(), key)
    definition = models.Definition.model_validate(record)
    result = verify.definition_publisher(definition)
    assert result.definition == definition.id
    assert result.digest == definition.digest


def test_publisher_signature_verifies_with_pinned_key():
    key = crypto.generate_keypair("ML-DSA-65")
    record = publisher.record(definition_record(), key)
    definition = models.Definition.model_validate(record)
    store = crypto.TrustStore.from_public_key(key)
    assert verify.definition_publisher(definition, store).digest == DIGEST


def test_publisher_signature_is_required():
    definition = models.Definition.model_validate(definition_record())
    with pytest.raises(AgentTrustError) as exc:
        verify.definition_publisher(definition)
    assert exc.value.reason == DenyReason.DEFINITION_PUBLISHER_MISSING


def test_publisher_signature_rejects_tampered_digest():
    key = crypto.generate_keypair("ML-DSA-65")
    record = publisher.record(definition_record(), key)
    record["digest"] = "sha256:" + "cd" * 32
    definition = models.Definition.model_validate(record)
    with pytest.raises(AgentTrustError) as exc:
        verify.definition_publisher(definition)
    assert exc.value.reason == DenyReason.SIGNATURE_INVALID


def test_publisher_signature_rejects_wrong_publisher_key():
    signer = crypto.generate_keypair("ML-DSA-65")
    other = crypto.generate_keypair("ML-DSA-65")
    record = publisher.record(definition_record(), signer)
    record["publisher_key"] = other.public_text
    definition = models.Definition.model_validate(record)
    with pytest.raises(AgentTrustError) as exc:
        verify.definition_publisher(definition)
    assert exc.value.reason == DenyReason.SIGNATURE_INVALID


def test_publisher_signature_pinned_store_rejects_other_key():
    signer = crypto.generate_keypair("ML-DSA-65")
    other = crypto.generate_keypair("ML-DSA-65")
    record = publisher.record(definition_record(), signer)
    definition = models.Definition.model_validate(record)
    with pytest.raises(AgentTrustError) as exc:
        verify.definition_publisher(definition, crypto.TrustStore.from_public_key(other))
    assert exc.value.reason == DenyReason.UNTRUSTED_KEY


def test_ed25519_publisher_is_rejected_by_ml_dsa_policy():
    signer = crypto.generate_keypair("Ed25519")
    record = publisher.record(definition_record(), signer)
    definition = models.Definition.model_validate(record)
    store = crypto.TrustStore.from_public_keys(
        signer.public_text,
        required_algs=["ML-DSA-65"],
    )
    with pytest.raises(AgentTrustError) as exc:
        verify.definition_publisher(definition, store)
    assert exc.value.reason == DenyReason.ALGORITHM_NOT_ALLOWED
