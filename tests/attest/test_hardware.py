from __future__ import annotations

import sys

import pytest

from agent_trust import crypto, models
from agent_trust.attest import (
    CommandQuoteVerifier,
    HardwareAttestationVerifier,
    sign_quote,
)
from agent_trust.attest.errors import AttestationError

T0 = 1_786_000_000
DIGEST = "sha256:" + "ab" * 32
INSTANCE = "instance:run-01"
NONCE = "nonce-proof-0001"
QUOTE = "cXVvdGU"


class RecordingVerifier:
    def __init__(self) -> None:
        self.calls: list[dict] = []

    def verify(self, quote, *, quote_format, expected_nonce, definition_digest, instance):
        self.calls.append(
            {
                "quote": quote,
                "quote_format": quote_format,
                "nonce": expected_nonce,
                "definition": definition_digest,
                "instance": instance,
            }
        )


def quote_envelope(keys, *, include_quote=True):
    payload = {
        "type": models.HARDWARE_QUOTE_TYPE,
        "definition_digest": DIGEST,
        "environment_digest": "sha256:" + "cd" * 32,
        "instance": INSTANCE,
        "nonce": NONCE,
        "measured_at": T0,
        "strength": "hardware",
        "vendor": "vendor:acme",
        "ext": {},
    }
    if include_quote:
        payload["quote"] = QUOTE
        payload["quote_format"] = "test-quote-v1"
    return sign_quote(payload, keys.attest)


def test_hardware_verifier_calls_quote_parser(keys):
    parser = RecordingVerifier()
    verifier = HardwareAttestationVerifier(
        crypto.TrustStore.from_public_key(keys.attest.public_text),
        quote_verifier=parser,
        require_quote=True,
    )
    value = verifier.verify(
        quote_envelope(keys),
        minimum="hardware",
        now=T0 + 1,
        definition_digest=DIGEST,
        instance=INSTANCE,
        nonce=NONCE,
    )
    assert value.vendor == "vendor:acme"
    assert parser.calls == [
        {
            "quote": QUOTE,
            "quote_format": "test-quote-v1",
            "nonce": NONCE,
            "definition": DIGEST,
            "instance": INSTANCE,
        }
    ]


def test_hardware_verifier_requires_raw_quote(keys):
    verifier = HardwareAttestationVerifier(
        crypto.TrustStore.from_public_key(keys.attest.public_text),
        require_quote=True,
    )
    envelope = quote_envelope(keys, include_quote=False)
    with pytest.raises(AttestationError):
        verifier.verify(
            envelope,
            minimum="hardware",
            now=T0 + 1,
            definition_digest=DIGEST,
            instance=INSTANCE,
            nonce=NONCE,
        )


COMMAND_SCRIPT = """
import json, sys
payload = json.load(sys.stdin)
if payload["nonce"] != "nonce-proof-0001":
    sys.exit(2)
"""


def test_command_quote_verifier_accepts_and_rejects():
    command = [sys.executable, "-c", COMMAND_SCRIPT]
    verifier = CommandQuoteVerifier(command)
    verifier.verify(
        QUOTE,
        quote_format="test-quote-v1",
        expected_nonce=NONCE,
        definition_digest=DIGEST,
        instance=INSTANCE,
    )
    with pytest.raises(AttestationError):
        verifier.verify(
            QUOTE,
            quote_format="test-quote-v1",
            expected_nonce="nonce-other-0001",
            definition_digest=DIGEST,
            instance=INSTANCE,
        )
