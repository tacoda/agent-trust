from __future__ import annotations

from agent_trust import crypto, models
from agent_trust.agent import AgentSidecar
from agent_trust.attest import AttestationAdapter
from agent_trust.connect import ConnectorUnavailable, ConnectService, StaticConnector
from agent_trust.gate import Gate, GateConfig, PolicyDecision

T0 = 1_786_000_000
INPUT_HASH = "sha256:" + "55" * 32
REQUEST = {
    "action": "github.issue.read",
    "resource": "repo:acme/widgets",
    "input_hash": INPUT_HASH,
}


def make_proof(keys, authority, credential, *, now=T0 + 2, request=REQUEST):
    sidecar = AgentSidecar(keys.instance)
    sidecar.load_credential(credential, authority.trust_store, now=now - 1)
    envelope = sidecar.proof(request["action"], request["resource"], request["input_hash"], now=now)
    return envelope, sidecar


def test_allow_and_receipt(
    gate, keys, authority, registry, issued_credential_envelope, evidence_store, grant_envelope
):
    proof, _ = make_proof(keys, authority, issued_credential_envelope)
    decision = gate.authorize(
        credential=issued_credential_envelope,
        proof=proof,
        request=REQUEST,
        now=T0 + 3,
    )
    assert decision.allowed
    assert decision.reason == "allowed"
    assert decision.receipt is not None
    receipt = gate.verify_receipt(decision.receipt, now=T0 + 4)
    assert receipt.decision == "allow"
    assert receipt.account == "account:deploy-bot"
    assert receipt.action == "github.issue.read"
    assert receipt.registry_version == registry.version
    assert receipt.claims["grant"] == grant_envelope["payload"]["id"]
    report = evidence_store.verify()
    assert report.ok, report.errors
    assert report.count == 1


def test_expired_credential_denied(
    gate, keys, authority, issued_credential_envelope, evidence_store
):
    proof, _ = make_proof(keys, authority, issued_credential_envelope)
    decision = gate.authorize(
        credential=issued_credential_envelope,
        proof=proof,
        request=REQUEST,
        now=T0 + 901,
    )
    assert not decision.allowed
    assert decision.reason == "credential_expired"
    assert decision.receipt is not None
    assert decision.receipt["payload"]["reason"] == "credential_expired"
    assert evidence_store.verify().ok


def test_revoked_grant_denied(
    gate, keys, authority, registry, issued_credential_envelope, grant_envelope
):
    proof, _ = make_proof(keys, authority, issued_credential_envelope)
    registry.revoke(grant_envelope["payload"]["id"], actor="operator:test", now=T0 + 2)
    decision = gate.authorize(
        credential=issued_credential_envelope,
        proof=proof,
        request=REQUEST,
        now=T0 + 3,
    )
    assert not decision.allowed
    assert decision.reason == "entity_not_active"
    assert decision.receipt["payload"]["reason"] == "entity_not_active"


def test_publisher_signature_required(
    gate, keys, authority, registry, issued_credential_envelope, evidence_store
):
    strict = Gate(
        registry,
        authority_store=crypto.TrustStore.from_public_keys(keys.issuer.public_text),
        registry_store=registry.trust_store,
        key=keys.gate,
        config=GateConfig(
            gate_id="gate:acme",
            require_signed_grant=False,
            require_attestation_evidence=False,
            require_publisher_signature=True,
        ),
        evidence=evidence_store,
    )
    proof, _ = make_proof(keys, authority, issued_credential_envelope)
    decision = strict.authorize(
        credential=issued_credential_envelope,
        proof=proof,
        request=REQUEST,
        now=T0 + 3,
    )
    assert not decision.allowed
    assert decision.reason == "definition_publisher_missing"


def hardware_quote(keys, nonce, *, instance="instance:run-01", definition=None):
    return crypto.sign(
        {
            "type": models.HARDWARE_QUOTE_TYPE,
            "definition_digest": definition or ("sha256:" + "ab" * 32),
            "environment_digest": "sha256:" + "11" * 32,
            "instance": instance,
            "nonce": nonce,
            "measured_at": T0 + 1,
            "strength": "hardware",
            "vendor": "vendor:acme",
            "ext": {},
        },
        models.HARDWARE_QUOTE_TYPE,
        keys.attest,
    )


def test_hardware_quote_allows(gate, keys, authority, issued_credential_envelope):
    proof, _ = make_proof(keys, authority, issued_credential_envelope)
    quote = hardware_quote(keys, proof["payload"]["nonce"])
    decision = gate.authorize(
        credential=issued_credential_envelope,
        proof=proof,
        request={**REQUEST, "hardware_quote": quote},
        now=T0 + 3,
    )
    assert decision.allowed
    assert decision.claims["hardware_quote"] == "vendor:acme"


def test_hardware_quote_is_required(
    gate, keys, authority, registry, issued_credential_envelope, evidence_store
):
    strict = Gate(
        registry,
        authority_store=crypto.TrustStore.from_public_keys(keys.issuer.public_text),
        registry_store=registry.trust_store,
        key=keys.gate,
        config=GateConfig(
            gate_id="gate:acme",
            require_signed_grant=False,
            require_attestation_evidence=False,
            require_hardware_quote=True,
        ),
        hardware_quote_store=crypto.TrustStore.from_public_keys(keys.attest.public_text),
        evidence=evidence_store,
    )
    proof, _ = make_proof(keys, authority, issued_credential_envelope)
    decision = strict.authorize(
        credential=issued_credential_envelope,
        proof=proof,
        request=REQUEST,
        now=T0 + 3,
    )
    assert not decision.allowed
    assert decision.reason == "attestation_invalid"


def test_hardware_quote_nonce_must_match(gate, keys, authority, issued_credential_envelope):
    proof, _ = make_proof(keys, authority, issued_credential_envelope)
    quote = hardware_quote(keys, "nonce-other-0001")
    decision = gate.authorize(
        credential=issued_credential_envelope,
        proof=proof,
        request={**REQUEST, "hardware_quote": quote},
        now=T0 + 3,
    )
    assert not decision.allowed
    assert decision.reason == "attestation_invalid"


def test_scope_denied(gate, keys, authority, issued_credential_envelope):
    other_request = dict(REQUEST, resource="repo:other/widgets")
    proof, _ = make_proof(keys, authority, issued_credential_envelope, request=other_request)
    decision = gate.authorize(
        credential=issued_credential_envelope,
        proof=proof,
        request=other_request,
        now=T0 + 3,
    )
    assert not decision.allowed
    assert decision.reason == "scope_denied"


def test_attestation_too_weak(
    keys, authority, registry, issued_credential_envelope, evidence_store
):
    gate = Gate(
        registry,
        authority_store=crypto.TrustStore.from_public_keys(keys.issuer.public_text),
        registry_store=registry.trust_store,
        key=keys.gate,
        config=GateConfig(
            gate_id="gate:acme",
            min_attestation=models.AttestationStrength.PLATFORM,
            require_signed_grant=False,
            require_attestation_evidence=False,
        ),
        evidence=evidence_store,
    )
    proof, _ = make_proof(keys, authority, issued_credential_envelope)
    decision = gate.authorize(
        credential=issued_credential_envelope,
        proof=proof,
        request=REQUEST,
        now=T0 + 3,
    )
    assert not decision.allowed
    assert decision.reason == "attestation_too_weak"


def test_proof_replay_denied(gate, keys, authority, issued_credential_envelope):
    proof, _ = make_proof(keys, authority, issued_credential_envelope)
    first = gate.authorize(
        credential=issued_credential_envelope,
        proof=proof,
        request=REQUEST,
        now=T0 + 3,
    )
    assert first.allowed
    second = gate.authorize(
        credential=issued_credential_envelope,
        proof=proof,
        request=REQUEST,
        now=T0 + 4,
    )
    assert not second.allowed
    assert second.reason == "proof_replay"


def test_policy_denied(keys, authority, registry, issued_credential_envelope, evidence_store):
    class DenyPolicy:
        def evaluate(self, context):
            return PolicyDecision(False, "policy_denied", {"rule": "test"})

    gate = Gate(
        registry,
        authority_store=crypto.TrustStore.from_public_keys(keys.issuer.public_text),
        registry_store=registry.trust_store,
        key=keys.gate,
        config=GateConfig(
            gate_id="gate:acme",
            require_signed_grant=False,
            require_attestation_evidence=False,
        ),
        policy=DenyPolicy(),
        evidence=evidence_store,
    )
    proof, _ = make_proof(keys, authority, issued_credential_envelope)
    decision = gate.authorize(
        credential=issued_credential_envelope,
        proof=proof,
        request=REQUEST,
        now=T0 + 3,
    )
    assert not decision.allowed
    assert decision.reason == "policy_denied"


def test_object_state_suspended(
    keys, authority, registry, issued_credential_envelope, evidence_store
):
    statement = {
        "type": models.OBJECT_STATE_TYPE,
        "object": "github:acme/widgets",
        "state": "suspended",
        "attributes": {},
        "source": "github",
        "issued_at": T0,
        "expires_at": T0 + 60,
    }
    envelope = crypto.sign(statement, models.OBJECT_STATE_TYPE, keys.connect)

    class Connect:
        def check(self, object_ref, *, now):
            return envelope

    gate = Gate(
        registry,
        authority_store=crypto.TrustStore.from_public_keys(keys.issuer.public_text),
        registry_store=registry.trust_store,
        key=keys.gate,
        config=GateConfig(
            gate_id="gate:acme",
            require_object_state=True,
            require_signed_grant=False,
            require_attestation_evidence=False,
        ),
        object_state=Connect(),
        object_state_store=crypto.TrustStore.from_public_keys(keys.connect.public_text),
        evidence=evidence_store,
    )
    request = dict(REQUEST, object_ref="github:acme/widgets")
    proof, _ = make_proof(keys, authority, issued_credential_envelope, request=request)
    decision = gate.authorize(
        credential=issued_credential_envelope,
        proof=proof,
        request=request,
        now=T0 + 3,
    )
    assert not decision.allowed
    assert decision.reason == "object_state_suspended"


def test_missing_evidence_sink_denies(keys, authority, registry, issued_credential_envelope):
    gate = Gate(
        registry,
        authority_store=crypto.TrustStore.from_public_keys(keys.issuer.public_text),
        registry_store=registry.trust_store,
        key=keys.gate,
        config=GateConfig(
            gate_id="gate:acme",
            require_receipts=True,
            require_signed_grant=False,
            require_attestation_evidence=False,
        ),
        evidence=None,
    )
    proof, _ = make_proof(keys, authority, issued_credential_envelope)
    decision = gate.authorize(
        credential=issued_credential_envelope,
        proof=proof,
        request=REQUEST,
        now=T0 + 3,
    )
    assert not decision.allowed
    assert decision.reason == "receipt_required"
    assert decision.receipt is None


def test_registry_rollback_denied(
    keys, authority, registry, issued_credential_envelope, evidence_store
):
    class SequenceRegistry:
        def __init__(self, envelopes):
            self.envelopes = list(envelopes)

        def snapshot(self, ids=None, *, now, min_version=None):
            return self.envelopes.pop(0)

    first, _ = registry.read_snapshot(now=T0 + 1)
    registry.register(
        {
            "kind": "principal",
            "id": "principal:extra@acme",
            "org": "acme",
            "status": "active",
            "version": 0,
            "ext": {},
        },
        actor="operator:test",
        now=T0 + 2,
    )
    second, _ = registry.read_snapshot(now=T0 + 3)
    client = SequenceRegistry([second, first])
    gate = Gate(
        client,
        authority_store=crypto.TrustStore.from_public_keys(keys.issuer.public_text),
        registry_store=registry.trust_store,
        key=keys.gate,
        config=GateConfig(
            gate_id="gate:acme",
            snapshot_cache_ttl=0,
            require_signed_grant=False,
            require_attestation_evidence=False,
        ),
        evidence=evidence_store,
    )
    proof_one, _ = make_proof(keys, authority, issued_credential_envelope)
    allow = gate.authorize(
        credential=issued_credential_envelope,
        proof=proof_one,
        request=REQUEST,
        now=T0 + 4,
    )
    assert allow.allowed
    proof_two, _ = make_proof(keys, authority, issued_credential_envelope, now=T0 + 5)
    deny = gate.authorize(
        credential=issued_credential_envelope,
        proof=proof_two,
        request=REQUEST,
        now=T0 + 6,
    )
    assert not deny.allowed
    assert deny.reason == "registry_rollback"


def test_scope_narrowed_allows_covered_request(
    gate, keys, authority, registry, issued_credential_envelope, grant_envelope
):
    registry.narrow(
        grant_envelope["payload"]["id"],
        {
            "capabilities": [
                {"action": "github.issue.read", "resource": "repo:acme/widgets"},
            ],
            "constraints": {"tokens": 100},
        },
        actor="operator:test",
        now=T0 + 2,
    )
    proof, _ = make_proof(keys, authority, issued_credential_envelope)
    allowed = gate.authorize(
        credential=issued_credential_envelope,
        proof=proof,
        request=REQUEST,
        now=T0 + 3,
    )
    assert allowed.allowed
    assert allowed.claims["effective_scope"]["constraints"] == {"tokens": 100}

    other_request = dict(REQUEST, resource="repo:acme/other")
    other_proof, _ = make_proof(
        keys, authority, issued_credential_envelope, now=T0 + 4, request=other_request
    )
    denied = gate.authorize(
        credential=issued_credential_envelope,
        proof=other_proof,
        request=other_request,
        now=T0 + 5,
    )
    assert not denied.allowed
    assert denied.reason == "scope_denied"


def test_parent_revocation_denies_child(
    gate, keys, authority, registry, issued_credential_envelope, grant_envelope
):
    child_definition = {
        "kind": "definition",
        "id": "definition:child-bot@1",
        "account_id": "account:child-bot",
        "name": "child-bot",
        "harness": "open-refinery",
        "revision": 1,
        "digest": "sha256:" + "cd" * 32,
        "status": "published",
        "version": 0,
        "ext": {},
    }
    child_instance = {
        "kind": "instance",
        "id": "instance:child-run-01",
        "definition_id": "definition:child-bot@1",
        "key": keys.instance.public_text,
        "launched_at": T0,
        "expires_at": T0 + 86400,
        "attestation": "launcher",
        "status": "active",
        "version": 0,
        "ext": {},
    }
    registry.register(child_definition, actor="operator:test", now=T0)
    registry.register(child_instance, actor="operator:test", now=T0)
    child_grant = authority.delegate_grant(
        grant_envelope["payload"]["id"],
        "account:child-bot",
        {
            "capabilities": [
                {"action": "github.issue.read", "resource": "repo:acme/*"},
            ],
            "constraints": {"tokens": 500},
        },
        now=T0 + 1,
        budget={"tokens": 500},
        delegation_depth=1,
        ttl=1000,
    )
    child_credential = authority.issue_credential(
        account_id="account:child-bot",
        definition_id="definition:child-bot@1",
        instance_id="instance:child-run-01",
        grant_id=child_grant["payload"]["id"],
        key=keys.instance.public_text,
        now=T0 + 2,
    )
    proof, _ = make_proof(keys, authority, child_credential, now=T0 + 3)
    allowed = gate.authorize(
        credential=child_credential,
        proof=proof,
        request=REQUEST,
        now=T0 + 4,
    )
    assert allowed.allowed, allowed

    registry.revoke(grant_envelope["payload"]["id"], actor="operator:test", now=T0 + 5)
    second_proof, _ = make_proof(keys, authority, child_credential, now=T0 + 6)
    denied = gate.authorize(
        credential=child_credential,
        proof=second_proof,
        request=REQUEST,
        now=T0 + 7,
    )
    assert not denied.allowed
    assert denied.reason == "entity_not_active"


def launcher_evidence(keys, *, digest="sha256:" + "ab" * 32, instance="instance:run-01"):
    adapter = AttestationAdapter(keys.attest, strength="launcher", launcher="launcher:test")
    return adapter.measure(digest, instance, now=T0)


def test_attestation_evidence_allows(gate, keys, authority, issued_credential_envelope):
    evidence = launcher_evidence(keys)
    proof, _ = make_proof(keys, authority, issued_credential_envelope)
    decision = gate.authorize(
        credential=issued_credential_envelope,
        proof=proof,
        request={**REQUEST, "attestation": evidence},
        now=T0 + 3,
    )
    assert decision.allowed, decision
    assert decision.claims["attestation_evidence"] == "launcher"


def test_attestation_evidence_digest_mismatch(gate, keys, authority, issued_credential_envelope):
    evidence = launcher_evidence(keys, digest="sha256:" + "cd" * 32)
    proof, _ = make_proof(keys, authority, issued_credential_envelope)
    decision = gate.authorize(
        credential=issued_credential_envelope,
        proof=proof,
        request={**REQUEST, "attestation": evidence},
        now=T0 + 3,
    )
    assert not decision.allowed
    assert decision.reason == "attestation_invalid"


def test_self_evidence_below_launcher_minimum(
    keys, authority, registry, issued_credential_envelope, evidence_store
):
    gate = Gate(
        registry,
        authority_store=crypto.TrustStore.from_public_keys(keys.issuer.public_text),
        registry_store=registry.trust_store,
        key=keys.gate,
        config=GateConfig(
            gate_id="gate:acme",
            min_attestation=models.AttestationStrength.LAUNCHER,
            require_signed_grant=False,
        ),
        attestation_store=crypto.TrustStore.from_public_keys(keys.attest.public_text),
        evidence=evidence_store,
    )
    adapter = AttestationAdapter(keys.attest, strength="self")
    evidence = adapter.measure("sha256:" + "ab" * 32, "instance:run-01", now=T0)
    proof, _ = make_proof(keys, authority, issued_credential_envelope)
    decision = gate.authorize(
        credential=issued_credential_envelope,
        proof=proof,
        request={**REQUEST, "attestation": evidence},
        now=T0 + 3,
    )
    assert not decision.allowed
    assert decision.reason == "attestation_too_weak"


def test_attestation_evidence_required(
    keys, authority, registry, issued_credential_envelope, evidence_store
):
    gate = Gate(
        registry,
        authority_store=crypto.TrustStore.from_public_keys(keys.issuer.public_text),
        registry_store=registry.trust_store,
        key=keys.gate,
        config=GateConfig(
            gate_id="gate:acme",
            require_attestation_evidence=True,
            require_signed_grant=False,
        ),
        attestation_store=crypto.TrustStore.from_public_keys(keys.attest.public_text),
        evidence=evidence_store,
    )
    proof, _ = make_proof(keys, authority, issued_credential_envelope)
    decision = gate.authorize(
        credential=issued_credential_envelope,
        proof=proof,
        request=REQUEST,
        now=T0 + 3,
    )
    assert not decision.allowed
    assert decision.reason == "attestation_invalid"


def test_object_state_active_allows(
    keys, authority, registry, issued_credential_envelope, evidence_store
):
    connect = ConnectService(keys.connect, {"github": StaticConnector("active")})
    gate = Gate(
        registry,
        authority_store=crypto.TrustStore.from_public_keys(keys.issuer.public_text),
        registry_store=registry.trust_store,
        key=keys.gate,
        config=GateConfig(
            gate_id="gate:acme",
            require_object_state=True,
            require_signed_grant=False,
            require_attestation_evidence=False,
        ),
        object_state=connect,
        object_state_store=crypto.TrustStore.from_public_keys(keys.connect.public_text),
        evidence=evidence_store,
    )
    request = dict(REQUEST, object_ref="github:acme/widgets")
    proof, _ = make_proof(keys, authority, issued_credential_envelope, request=request)
    decision = gate.authorize(
        credential=issued_credential_envelope,
        proof=proof,
        request=request,
        now=T0 + 3,
    )
    assert decision.allowed, decision
    assert decision.claims["object_state"] == "active"


def test_object_state_stale_denied(
    keys, authority, registry, issued_credential_envelope, evidence_store
):
    connect = ConnectService(keys.connect, {"github": StaticConnector("active")}, ttl=5)
    statement = connect.check("github:acme/widgets", now=T0 + 1)

    class FixedConnect:
        def check(self, object_ref, *, now):
            return statement

    gate = Gate(
        registry,
        authority_store=crypto.TrustStore.from_public_keys(keys.issuer.public_text),
        registry_store=registry.trust_store,
        key=keys.gate,
        config=GateConfig(
            gate_id="gate:acme",
            require_object_state=True,
            require_signed_grant=False,
            require_attestation_evidence=False,
        ),
        object_state=FixedConnect(),
        object_state_store=crypto.TrustStore.from_public_keys(keys.connect.public_text),
        evidence=evidence_store,
    )
    request = dict(REQUEST, object_ref="github:acme/widgets")
    proof, _ = make_proof(keys, authority, issued_credential_envelope, now=T0 + 7, request=request)
    decision = gate.authorize(
        credential=issued_credential_envelope,
        proof=proof,
        request=request,
        now=T0 + 7,
    )
    assert not decision.allowed
    assert decision.reason == "object_state_stale"


def test_object_state_connector_outage_denied(
    keys, authority, registry, issued_credential_envelope, evidence_store
):
    connect = ConnectService(
        keys.connect,
        {"github": StaticConnector("active", error=ConnectorUnavailable("github is down"))},
    )
    gate = Gate(
        registry,
        authority_store=crypto.TrustStore.from_public_keys(keys.issuer.public_text),
        registry_store=registry.trust_store,
        key=keys.gate,
        config=GateConfig(
            gate_id="gate:acme",
            require_object_state=True,
            require_signed_grant=False,
            require_attestation_evidence=False,
        ),
        object_state=connect,
        object_state_store=crypto.TrustStore.from_public_keys(keys.connect.public_text),
        evidence=evidence_store,
    )
    request = dict(REQUEST, object_ref="github:acme/widgets")
    proof, _ = make_proof(keys, authority, issued_credential_envelope, request=request)
    decision = gate.authorize(
        credential=issued_credential_envelope,
        proof=proof,
        request=request,
        now=T0 + 3,
    )
    assert not decision.allowed
    assert decision.reason == "object_state_unknown"
