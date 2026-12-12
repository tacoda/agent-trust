from __future__ import annotations

import sys

import pytest

from agent_trust import crypto
from agent_trust.authority import CustodySigner
from agent_trust.command_custody import CommandCustody

PAYLOAD_TYPE = "agent-trust.test.payload.v1"
PAYLOAD = {"type": PAYLOAD_TYPE, "value": 42}
SIGN_SCRIPT = """
import sys
from agent_trust import crypto
key = crypto.keypair_from_private_text(sys.argv[1])
print(crypto.b64u_encode(key.sign(sys.stdin.buffer.read())))
"""


def _command(key: crypto.KeyPair) -> list[str]:
    return [sys.executable, "-c", SIGN_SCRIPT, key.private_text]


def test_command_custody_signs_and_verifies():
    key = crypto.generate_keypair("ML-DSA-65")
    custody = CommandCustody(public_text=key.public_text, command=_command(key))
    signature = custody.sign(b"payload")
    key.public_key.verify(signature, b"payload")
    assert custody.kid == key.kid
    assert custody.alg == "ML-DSA-65"


def test_command_custody_rejects_wrong_key():
    signer = crypto.generate_keypair("ML-DSA-65")
    other = crypto.generate_keypair("ML-DSA-65")
    custody = CommandCustody(public_text=signer.public_text, command=_command(other))
    with pytest.raises(RuntimeError):
        custody.sign(b"payload")


def test_custody_signer_uses_command_custody():
    key = crypto.generate_keypair("ML-DSA-65")
    signer = CustodySigner(CommandCustody(public_text=key.public_text, command=_command(key)))
    envelope = signer.sign(PAYLOAD, PAYLOAD_TYPE)
    assert (
        crypto.verify(
            envelope,
            PAYLOAD_TYPE,
            crypto.TrustStore.from_public_key(key),
        )["value"]
        == 42
    )
