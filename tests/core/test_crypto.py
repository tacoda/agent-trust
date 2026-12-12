from __future__ import annotations

import copy

import pytest

from signet import canonical, crypto
from signet.errors import (
    AlgorithmError,
    EnvelopeError,
    InvalidSignatureError,
    PayloadTypeError,
    UnsupportedCriticalExtensionError,
    UntrustedKeyError,
)

PAYLOAD = {"type": "signet.test.payload.v1", "value": 42}
PAYLOAD_TYPE = "signet.test.payload.v1"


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
    assert message.startswith(b"signet.v1." + PAYLOAD_TYPE.encode() + b"\x00")
    assert message.endswith(canonical.encode(PAYLOAD))


def test_sign_requires_matching_type(keys):
    with pytest.raises(PayloadTypeError):
        crypto.sign({"type": "signet.other.v1"}, PAYLOAD_TYPE, keys.issuer)
    with pytest.raises(PayloadTypeError):
        crypto.sign({"value": 1}, PAYLOAD_TYPE, keys.issuer)


def test_verify_requires_matching_type(keys, issuer_store):
    envelope = crypto.sign(PAYLOAD, PAYLOAD_TYPE, keys.issuer)
    with pytest.raises(PayloadTypeError):
        crypto.verify(envelope, "signet.other.v1", issuer_store)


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
