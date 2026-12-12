from __future__ import annotations

from dataclasses import dataclass

import pytest

from signet import crypto, models

T0 = 1_786_000_000


@dataclass(frozen=True)
class Keys:
    issuer: crypto.KeyPair
    registry: crypto.KeyPair
    instance: crypto.KeyPair
    gate: crypto.KeyPair
    connect: crypto.KeyPair
    attest: crypto.KeyPair
    attacker: crypto.KeyPair


@pytest.fixture(scope="session")
def keys() -> Keys:
    return Keys(
        issuer=crypto.keypair_from_seed(bytes(range(32))),
        registry=crypto.keypair_from_seed(bytes(range(32, 64))),
        instance=crypto.keypair_from_seed(bytes(range(1, 33))),
        gate=crypto.keypair_from_seed(bytes(range(64, 96))),
        connect=crypto.keypair_from_seed(bytes(range(160, 192))),
        attest=crypto.keypair_from_seed(bytes(range(192, 224))),
        attacker=crypto.keypair_from_seed(bytes(range(96, 128))),
    )


@pytest.fixture(scope="session")
def issuer_store(keys: Keys) -> crypto.TrustStore:
    return crypto.TrustStore.from_public_keys(keys.issuer.public_text)


@pytest.fixture(scope="session")
def registry_store(keys: Keys) -> crypto.TrustStore:
    return crypto.TrustStore.from_public_keys(keys.registry.public_text)


@pytest.fixture(scope="session")
def gate_store(keys: Keys) -> crypto.TrustStore:
    return crypto.TrustStore.from_public_keys(keys.gate.public_text)


@pytest.fixture
def credential_payload(keys: Keys) -> dict:
    return {
        "type": models.CREDENTIAL_TYPE,
        "iss": "authority:acme",
        "sub": {
            "principal": "principal:ian@acme",
            "account": "account:deploy-bot",
            "definition": "sha256:" + "00" * 32,
            "instance": "instance:run-01",
        },
        "key": keys.instance.public_text,
        "attestation": "launcher",
        "status": "registry:acme/accounts/deploy-bot",
        "grant": "grant:g1",
        "iat": T0,
        "exp": T0 + 900,
        "nonce": "nonce-credential-01",
        "ext": {},
    }


@pytest.fixture
def credential_envelope(keys: Keys, credential_payload: dict) -> dict:
    return crypto.sign(credential_payload, models.CREDENTIAL_TYPE, keys.issuer)


@pytest.fixture
def scope_dict() -> dict:
    return {
        "capabilities": [
            {"action": "github.issue.read", "resource": "repo:acme/**"},
        ],
        "constraints": {"tokens": 1000},
    }
