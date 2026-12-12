from __future__ import annotations

import pytest

from agent_trust import keyfiles
from agent_trust.authority import CustodySigner
from agent_trust.core import crypto, custody

PAYLOAD_TYPE = "agent-trust.test.payload.v1"
PAYLOAD = {"type": PAYLOAD_TYPE, "value": 42}


def test_plaintext_key_file_roundtrip(tmp_path):
    key = crypto.generate_keypair("ML-DSA-65")
    path = tmp_path / "key"
    keyfiles.write_key_file(path, key)
    assert not keyfiles.is_encrypted(path)
    loaded = keyfiles.read_key_file(path)
    assert loaded.kid == key.kid


def test_encrypted_key_file_roundtrip(tmp_path):
    key = crypto.generate_keypair("ML-DSA-65")
    path = tmp_path / "key"
    keyfiles.write_key_file(path, key, passphrase="correct horse battery staple")
    assert keyfiles.is_encrypted(path)
    raw = path.read_text(encoding="utf-8")
    assert key.private_text not in raw
    loaded = keyfiles.read_key_file(path, passphrase="correct horse battery staple")
    assert loaded.kid == key.kid


def test_encrypted_key_file_needs_the_right_passphrase(tmp_path):
    key = crypto.generate_keypair("ML-DSA-65")
    path = tmp_path / "key"
    keyfiles.write_key_file(path, key, passphrase="right")
    with pytest.raises(ValueError):
        keyfiles.read_key_file(path, passphrase="wrong")
    with pytest.raises(ValueError):
        keyfiles.read_key_file(path)


def test_custody_signer_uses_the_custody_key(tmp_path):
    key = crypto.generate_keypair("ML-DSA-65")
    signer = CustodySigner(custody.KeyPairCustody(key))
    assert signer.public_key == key.public_text
    assert signer.kid == key.kid
    envelope = signer.sign(PAYLOAD, PAYLOAD_TYPE)
    assert (
        crypto.verify(
            envelope,
            PAYLOAD_TYPE,
            crypto.TrustStore.from_public_key(key),
        )["value"]
        == 42
    )
