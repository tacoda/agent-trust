from __future__ import annotations

import copy

import pytest

from agent_trust import canonical, crypto
from agent_trust.core.errors import (
    AlgorithmError,
    EnvelopeError,
    InvalidSignatureError,
    PayloadTypeError,
    UnsupportedCriticalExtensionError,
    UntrustedKeyError,
)

PAYLOAD = {"type": "agent-trust.test.payload.v1", "value": 42}
PAYLOAD_TYPE = "agent-trust.test.payload.v1"


def test_key_encodings_roundtrip(keys):
    pair = keys.issuer
    assert pair.public_text.startswith("ed25519:")
    assert pair.private_text.startswith("ed25519-secret:")
    assert pair.kid.startswith("ed25519:")
    assert crypto.key_id(pair.public_text) == pair.kid
    assert crypto.public_key_text(crypto.decode_public_key(pair.public_text)) == pair.public_text
    assert crypto.keypair_from_private_text(pair.private_text).public_text == pair.public_text


def test_trust_store_requires_matching_kid(keys):
    store = crypto.TrustStore()
    kid = store.add_public_key(keys.issuer.public_text)
    assert kid == keys.issuer.kid
    assert store.get(kid) is not None
    with pytest.raises(ValueError):
        store.add("ed25519:" + "a" * 43, keys.issuer.public_text)


def test_sign_and_verify(keys, issuer_store):
    envelope = crypto.sign(PAYLOAD, PAYLOAD_TYPE, keys.issuer)
    assert envelope["sig"]["alg"] == "Ed25519"
    assert envelope["sig"]["kid"] == keys.issuer.kid
    assert crypto.verify(envelope, PAYLOAD_TYPE, issuer_store) == PAYLOAD


def test_signed_bytes_include_domain_and_type():
    message = crypto.signed_bytes(PAYLOAD, PAYLOAD_TYPE)
    assert message.startswith(b"agent-trust.v1." + PAYLOAD_TYPE.encode() + b"\x00")
    assert message.endswith(canonical.encode(PAYLOAD))


def test_sign_requires_matching_type(keys):
    with pytest.raises(PayloadTypeError):
        crypto.sign({"type": "agent-trust.other.v1"}, PAYLOAD_TYPE, keys.issuer)
    with pytest.raises(PayloadTypeError):
        crypto.sign({"value": 1}, PAYLOAD_TYPE, keys.issuer)


def test_verify_requires_matching_type(keys, issuer_store):
    envelope = crypto.sign(PAYLOAD, PAYLOAD_TYPE, keys.issuer)
    with pytest.raises(PayloadTypeError):
        crypto.verify(envelope, "agent-trust.other.v1", issuer_store)


def test_verify_rejects_untrusted_key(keys, issuer_store):
    envelope = crypto.sign(PAYLOAD, PAYLOAD_TYPE, keys.attacker)
    with pytest.raises(UntrustedKeyError):
        crypto.verify(envelope, PAYLOAD_TYPE, issuer_store)


def test_verify_rejects_tampering(keys, issuer_store):
    envelope = crypto.sign(PAYLOAD, PAYLOAD_TYPE, keys.issuer)
    envelope = copy.deepcopy(envelope)
    envelope["payload"]["value"] = 43
    with pytest.raises(InvalidSignatureError):
        crypto.verify(envelope, PAYLOAD_TYPE, issuer_store)


def test_verify_rejects_unknown_algorithm(keys, issuer_store):
    envelope = crypto.sign(PAYLOAD, PAYLOAD_TYPE, keys.issuer)
    envelope["sig"]["alg"] = "RS256"
    with pytest.raises(AlgorithmError):
        crypto.verify(envelope, PAYLOAD_TYPE, issuer_store)


def test_verify_rejects_critical_extensions(keys, issuer_store):
    envelope = crypto.sign(PAYLOAD, PAYLOAD_TYPE, keys.issuer)
    envelope["sig"]["crit"] = ["exp"]
    with pytest.raises(UnsupportedCriticalExtensionError):
        crypto.verify(envelope, PAYLOAD_TYPE, issuer_store)


def test_verify_accepts_empty_critical_extensions(keys, issuer_store):
    envelope = crypto.sign(PAYLOAD, PAYLOAD_TYPE, keys.issuer)
    envelope["sig"]["crit"] = []
    assert crypto.verify(envelope, PAYLOAD_TYPE, issuer_store) == PAYLOAD


@pytest.mark.parametrize(
    "mutate",
    [
        lambda env: env.update({"extra": True}),
        lambda env: env.pop("sig"),
        lambda env: env["sig"].update({"extra": True}),
        lambda env: env["sig"].pop("kid"),
        lambda env: env["sig"].update({"alg": 1}),
        lambda env: env["sig"].update({"crit": "exp"}),
    ],
)
def test_verify_rejects_malformed_envelopes(keys, issuer_store, mutate):
    envelope = crypto.sign(PAYLOAD, PAYLOAD_TYPE, keys.issuer)
    mutate(envelope)
    with pytest.raises(EnvelopeError):
        crypto.verify(envelope, PAYLOAD_TYPE, issuer_store)


def test_sign_deep_copies_payload(keys):
    payload = {"type": PAYLOAD_TYPE, "nested": {"value": 1}}
    envelope = crypto.sign(payload, PAYLOAD_TYPE, keys.issuer)
    payload["nested"]["value"] = 2
    assert envelope["payload"]["nested"]["value"] == 1


def test_sign_rejects_wrong_kid(keys):
    with pytest.raises(EnvelopeError):
        crypto.sign(PAYLOAD, PAYLOAD_TYPE, keys.issuer, kid=keys.attacker.kid)


def test_deterministic_signature(keys):
    first = crypto.sign(PAYLOAD, PAYLOAD_TYPE, keys.issuer)
    second = crypto.sign(PAYLOAD, PAYLOAD_TYPE, keys.issuer)
    assert first == second


def _sizes(pair: crypto.KeyPair) -> tuple[int, int]:
    public = crypto.b64u_decode(pair.public_text.split(":", 1)[1])
    envelope = crypto.sign(PAYLOAD, PAYLOAD_TYPE, pair)
    signature = crypto.b64u_decode(envelope["sig"]["value"])
    return len(public), len(signature)


def test_default_keypair_is_ml_dsa_65():
    pair = crypto.generate_keypair()
    assert pair.alg == "ML-DSA-65"
    assert pair.public_text.startswith("ml-dsa-65:")
    assert pair.private_text.startswith("ml-dsa-65-secret:")


def test_keypair_from_seed_defaults_to_ml_dsa_65():
    pair = crypto.keypair_from_seed(bytes(range(32)))
    assert pair.alg == "ML-DSA-65"


def test_ml_dsa_65_roundtrip():
    pair = crypto.generate_keypair("ML-DSA-65")
    envelope = crypto.sign(PAYLOAD, PAYLOAD_TYPE, pair)
    assert envelope["sig"]["alg"] == "ML-DSA-65"
    assert envelope["sig"]["kid"] == pair.kid
    public_len, signature_len = _sizes(pair)
    assert public_len == 1952
    assert signature_len == 3309
    store = crypto.TrustStore.from_public_key(pair)
    assert store.required_algs == frozenset({"ML-DSA-65"})
    assert crypto.verify(envelope, PAYLOAD_TYPE, store) == PAYLOAD


def test_ml_dsa_87_roundtrip():
    pair = crypto.generate_keypair("ML-DSA-87")
    envelope = crypto.sign(PAYLOAD, PAYLOAD_TYPE, pair)
    public_len, signature_len = _sizes(pair)
    assert public_len == 2592
    assert signature_len == 4627
    store = crypto.TrustStore.from_public_key(pair)
    assert crypto.verify(envelope, PAYLOAD_TYPE, store) == PAYLOAD


def test_ml_dsa_from_seed_is_deterministic():
    seed = bytes(range(32))
    first = crypto.keypair_from_seed(seed, "ML-DSA-65")
    second = crypto.keypair_from_seed(seed, "ML-DSA-65")
    assert first.public_text == second.public_text
    assert first.kid == second.kid


def test_ed25519_is_legacy_not_pq():
    assert "Ed25519" not in crypto.PQ_ALGS
    assert "Ed25519" in crypto.LEGACY_VERIFICATION_ALGS


def test_pq_policy_rejects_ed25519(keys):
    envelope = crypto.sign(PAYLOAD, PAYLOAD_TYPE, keys.issuer)
    store = crypto.TrustStore.from_public_key(keys.issuer)
    with pytest.raises(AlgorithmError):
        crypto.verify(
            envelope,
            PAYLOAD_TYPE,
            store,
            required_algs={"ML-DSA-65", "ML-DSA-87"},
        )


def test_pq_policy_rejects_wrong_pq_alg(keys):
    pair = crypto.generate_keypair("ML-DSA-65")
    envelope = crypto.sign(PAYLOAD, PAYLOAD_TYPE, pair)
    store = crypto.TrustStore.from_public_key(pair)
    with pytest.raises(AlgorithmError):
        crypto.verify(envelope, PAYLOAD_TYPE, store, required_algs={"ML-DSA-87"})


def test_algorithm_confusion_is_rejected():
    pair = crypto.generate_keypair("ML-DSA-65")
    envelope = crypto.sign(PAYLOAD, PAYLOAD_TYPE, pair)
    envelope["sig"]["alg"] = "ML-DSA-87"
    store = crypto.TrustStore.from_public_key(pair)
    with pytest.raises((AlgorithmError, UntrustedKeyError)):
        crypto.verify(envelope, PAYLOAD_TYPE, store)


def test_ml_dsa_tamper_is_rejected():
    pair = crypto.generate_keypair("ML-DSA-65")
    envelope = crypto.sign(PAYLOAD, PAYLOAD_TYPE, pair)
    envelope = copy.deepcopy(envelope)
    envelope["payload"]["value"] = 43
    store = crypto.TrustStore.from_public_key(pair)
    with pytest.raises(InvalidSignatureError):
        crypto.verify(envelope, PAYLOAD_TYPE, store)


def test_unsupported_pq_algorithm_is_rejected():
    with pytest.raises(AlgorithmError):
        crypto.generate_keypair("ML-DSA-44")
