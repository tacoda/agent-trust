from __future__ import annotations

from dataclasses import dataclass

import pytest

from agent_trust import crypto, models
from agent_trust.authority import Authority, AuthorityConfig, LocalSigner
from agent_trust.evidence import EvidenceStore
from agent_trust.gate import Gate, GateConfig
from agent_trust.registry import Registry, Store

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
        issuer=crypto.keypair_from_seed(bytes(range(32)), "ML-DSA-65"),
        registry=crypto.keypair_from_seed(bytes(range(32, 64)), "ML-DSA-65"),
        instance=crypto.keypair_from_seed(bytes(range(1, 33)), "ML-DSA-65"),
        gate=crypto.keypair_from_seed(bytes(range(64, 96)), "ML-DSA-65"),
        connect=crypto.keypair_from_seed(bytes(range(160, 192)), "ML-DSA-65"),
        attest=crypto.keypair_from_seed(bytes(range(192, 224)), "ML-DSA-65"),
        attacker=crypto.keypair_from_seed(bytes(range(96, 128)), "ML-DSA-65"),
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


@pytest.fixture
def registry(keys: Keys, tmp_path) -> Registry:
    registry = Registry(
        Store(tmp_path / "registry.db"),
        keys.registry,
        registry_id="registry:acme",
    )
    try:
        yield registry
    finally:
        registry.close()


@pytest.fixture
def authority(keys: Keys, registry: Registry) -> Authority:
    return Authority(
        LocalSigner(keys.issuer),
        registry,
        registry.trust_store,
        config=AuthorityConfig(issuer_id="authority:acme"),
        registry_id="registry:acme",
        attestation_store=crypto.TrustStore.from_public_keys(keys.attest.public_text),
    )


@pytest.fixture
def directory(registry: Registry, keys: Keys) -> dict:
    scope = {
        "capabilities": [
            {"action": "github.issue.read", "resource": "repo:acme/**"},
        ],
        "constraints": {"tokens": 1000},
    }
    entities = {
        "principal": {
            "kind": "principal",
            "id": "principal:ian@acme",
            "org": "acme",
            "status": "active",
            "version": 0,
            "ext": {},
        },
        "account": {
            "kind": "account",
            "id": "account:deploy-bot",
            "principal_id": "principal:ian@acme",
            "handle": "deploy-bot@open-refinery.agent",
            "scope_ceiling": scope,
            "status": "active",
            "version": 0,
            "ext": {},
        },
        "child_account": {
            "kind": "account",
            "id": "account:child-bot",
            "principal_id": "principal:ian@acme",
            "handle": "child-bot@open-refinery.agent",
            "scope_ceiling": scope,
            "status": "active",
            "version": 0,
            "ext": {},
        },
        "definition": {
            "kind": "definition",
            "id": "definition:deploy-bot@1",
            "account_id": "account:deploy-bot",
            "name": "deploy-bot",
            "harness": "open-refinery",
            "revision": 1,
            "digest": "sha256:" + "ab" * 32,
            "status": "published",
            "version": 0,
            "ext": {},
        },
        "instance": {
            "kind": "instance",
            "id": "instance:run-01",
            "definition_id": "definition:deploy-bot@1",
            "key": keys.instance.public_text,
            "launched_at": T0,
            "expires_at": T0 + 86400,
            "attestation": "launcher",
            "status": "active",
            "version": 0,
            "ext": {},
        },
    }
    for entity in entities.values():
        registry.register(entity, actor="operator:test", now=T0)
    return entities


@pytest.fixture
def grant_envelope(authority: Authority, directory: dict) -> dict:
    return authority.issue_grant(
        "account:deploy-bot",
        {
            "capabilities": [
                {"action": "github.issue.read", "resource": "repo:acme/**"},
            ],
            "constraints": {"tokens": 1000},
        },
        now=T0,
        budget={"tokens": 1000},
        delegation_depth=2,
        delegable_to=["account:child-bot"],
    )


@pytest.fixture
def issued_credential_envelope(
    authority: Authority, grant_envelope: dict, directory: dict, keys: Keys
) -> dict:
    return authority.issue_credential(
        account_id="account:deploy-bot",
        definition_id="definition:deploy-bot@1",
        instance_id="instance:run-01",
        grant_id=grant_envelope["payload"]["id"],
        key=keys.instance.public_text,
        now=T0,
    )


@pytest.fixture
def evidence_store(keys: Keys, tmp_path) -> EvidenceStore:
    store = EvidenceStore(
        tmp_path / "evidence.db",
        crypto.TrustStore.from_public_keys(keys.gate.public_text),
    )
    try:
        yield store
    finally:
        store.close()


@pytest.fixture
def gate(keys: Keys, registry: Registry, evidence_store: EvidenceStore) -> Gate:
    return Gate(
        registry,
        authority_store=crypto.TrustStore.from_public_keys(keys.issuer.public_text),
        registry_store=registry.trust_store,
        key=keys.gate,
        config=GateConfig(
            gate_id="gate:acme",
            max_proof_ttl=60,
            require_signed_grant=False,
            require_attestation_evidence=False,
        ),
        attestation_store=crypto.TrustStore.from_public_keys(keys.attest.public_text),
        hardware_quote_store=crypto.TrustStore.from_public_keys(keys.attest.public_text),
        evidence=evidence_store,
    )
