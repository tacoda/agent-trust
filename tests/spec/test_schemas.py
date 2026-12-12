from __future__ import annotations

import json
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

from agent_trust import crypto

ROOT = Path(__file__).resolve().parents[2]
SCHEMAS_DIR = ROOT / "spec" / "schemas"
FIXTURES_DIR = ROOT / "spec" / "fixtures"


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


SCHEMAS: dict[str, dict] = {}
REGISTRY = Registry()
for path in sorted(SCHEMAS_DIR.glob("*.json")):
    document = load_json(path)
    SCHEMAS[document["$id"]] = document
    REGISTRY = REGISTRY.with_resource(
        document["$id"],
        Resource.from_contents(document, default_specification=DRAFT202012),
    )


def schema(name: str) -> dict:
    return SCHEMAS[f"urn:agent-trust:schema:v0.1:{name}"]


def validator(name: str) -> Draft202012Validator:
    return Draft202012Validator(schema(name), registry=REGISTRY)


def fixture_case(case_id: str) -> dict:
    for path in sorted(FIXTURES_DIR.glob("*.json")):
        if path.name == "keys.json":
            continue
        for case in load_json(path).get("cases", []):
            if case["id"] == case_id:
                return case
    raise KeyError(case_id)


def validate(name: str, instance: dict) -> None:
    errors = list(validator(name).iter_errors(instance))
    assert not errors, "\n".join(error.message for error in errors)


def test_schema_ids_are_unique():
    ids = [document["$id"] for document in SCHEMAS.values()]
    assert len(ids) == len(set(ids))


def test_all_schemas_are_2020_12():
    for document in SCHEMAS.values():
        assert document["$schema"] == "https://json-schema.org/draft/2020-12/schema"


def test_credential_schema():
    validate("credential", fixture_case("credential/hash")["value"])


def test_grant_schema():
    case = fixture_case("delegation/valid")
    validate("grant", case["parent"])
    validate("grant", case["child"])


def test_snapshot_schema_and_entities():
    payload = fixture_case("snapshot/valid-full")["envelope"]["payload"]
    validate("snapshot", payload)
    for entry in payload["entities"]:
        validate("entity", entry["entity"])


def test_snapshot_partial_proofs_validate():
    payload = fixture_case("snapshot/valid-partial")["envelope"]["payload"]
    validate("snapshot", payload)
    for entry in payload["entities"]:
        assert entry["proof"]
        validate("entity", entry["entity"])


def test_proof_schema():
    validate("proof", fixture_case("proof/valid")["envelope"]["payload"])


def test_receipt_schema():
    validate("receipt", fixture_case("receipt/valid")["envelope"]["payload"])


def test_object_state_schema():
    validate("object-state", fixture_case("object-state/valid")["envelope"]["payload"])


def test_attestation_schema():
    validate(
        "attestation", fixture_case("attestation/launcher-meets-launcher")["envelope"]["payload"]
    )


def test_envelope_schema():
    validate("envelope", fixture_case("envelope/valid")["envelope"])


def test_definition_with_publisher_fields_validates():
    definition = fixture_case("pq/definition/publisher-ml-dsa-65-valid")["definition"]
    validate("entity", definition)


def test_definition_publisher_schema():
    validate(
        "definition-publisher",
        {
            "type": "agent-trust.definition-publisher.v1",
            "definition": "definition:deploy-bot@1",
            "digest": "sha256:" + "ab" * 32,
        },
    )


def test_trust_anchor_set_schema():
    key = crypto.generate_keypair("ML-DSA-65")
    validate(
        "trust-anchor-set",
        {
            "type": "agent-trust.trust-anchor-set.v1",
            "issuer": "authority:acme",
            "issued_at": 1_786_000_000,
            "anchors": [
                {
                    "kid": key.kid,
                    "public_key": key.public_text,
                    "not_before": 1_786_000_000,
                }
            ],
            "ext": {},
        },
    )


def test_evidence_checkpoint_schema():
    validate(
        "evidence-checkpoint",
        {
            "type": "agent-trust.evidence.checkpoint.v1",
            "gate": "gate:acme",
            "seq": 1,
            "hash": "sha256:" + "ab" * 32,
            "at": 1_786_000_000,
        },
    )


def test_hardware_quote_schema():
    validate(
        "hardware-quote",
        {
            "type": "agent-trust.hardware-quote.v1",
            "definition_digest": "sha256:" + "ab" * 32,
            "environment_digest": "sha256:" + "cd" * 32,
            "instance": "instance:run-01",
            "nonce": "nonce-proof-0001",
            "measured_at": 1_786_000_001,
            "strength": "hardware",
            "vendor": "vendor:acme",
            "ext": {},
        },
    )


def test_entity_schema():
    validate("entity", fixture_case("entity/parse-principal")["value"])


def test_scope_schema():
    case = fixture_case("scope/effective")
    for key in ("signed", "registry", "ceiling"):
        validate("scope", case[key])


def test_unknown_field_is_rejected():
    payload = dict(fixture_case("credential/hash")["value"])
    payload["unexpected"] = True
    assert not validator("credential").is_valid(payload)


def test_missing_required_field_is_rejected():
    payload = dict(fixture_case("credential/hash")["value"])
    payload.pop("nonce")
    assert not validator("credential").is_valid(payload)


def test_wrong_attestation_is_rejected():
    payload = dict(fixture_case("credential/hash")["value"])
    payload["attestation"] = "root"
    assert not validator("credential").is_valid(payload)
