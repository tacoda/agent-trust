"""Generate the ML-DSA conformance fixtures.

ML-DSA signing is randomized, so the signatures in ``spec/fixtures/pq.json`` are
a fixed snapshot. Re-running this script changes them. The verifier side is
deterministic.

The file covers the envelope plus every signed payload type: credential, grant,
snapshot, proof, receipt, object state, and attestation. Each case pins the
expected algorithm policy through ``required_algs``.
"""

from __future__ import annotations

import copy
import json
import shutil
from pathlib import Path

from agent_trust import crypto, models
from agent_trust.core import anchors, publisher

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "spec" / "fixtures"
PACKAGE_FIXTURES = ROOT / "src" / "agent_trust" / "conformance" / "fixtures"
SUITE = "agent-trust/v0.1"
PAYLOAD_TYPE = "agent-trust.test.payload.v1"
PAYLOAD = {"type": PAYLOAD_TYPE, "value": 65}


def write_document(name: str, cases: list[dict]) -> None:
    path = FIXTURES / name
    path.write_text(
        json.dumps(
            {"suite": SUITE, "cases": cases},
            indent=2,
            sort_keys=True,
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )
    print(f"wrote {path.relative_to(ROOT)} ({len(cases)} cases)")


def case(case_id: str, kind: str, **fields) -> dict:
    return {"id": case_id, "kind": kind, **fields}


def fixture_case(filename: str, case_id: str) -> dict:
    document = json.loads((FIXTURES / filename).read_text(encoding="utf-8"))
    return next(item for item in document["cases"] if item["id"] == case_id)


def main() -> None:
    ML65 = crypto.keypair_from_seed(bytes(range(32, 64)), "ML-DSA-65")
    ML87 = crypto.keypair_from_seed(bytes(range(64, 96)), "ML-DSA-87")

    issuer65 = crypto.keypair_from_seed(bytes([1]) * 32, "ML-DSA-65")
    issuer87 = crypto.keypair_from_seed(bytes([2]) * 32, "ML-DSA-87")
    registry65 = crypto.keypair_from_seed(bytes([3]) * 32, "ML-DSA-65")
    registry87 = crypto.keypair_from_seed(bytes([4]) * 32, "ML-DSA-87")
    gate65 = crypto.keypair_from_seed(bytes([5]) * 32, "ML-DSA-65")
    gate87 = crypto.keypair_from_seed(bytes([6]) * 32, "ML-DSA-87")
    connect65 = crypto.keypair_from_seed(bytes([7]) * 32, "ML-DSA-65")
    attest65 = crypto.keypair_from_seed(bytes([8]) * 32, "ML-DSA-65")
    instance65 = crypto.keypair_from_seed(bytes([9]) * 32, "ML-DSA-65")
    instance87 = crypto.keypair_from_seed(bytes([10]) * 32, "ML-DSA-87")
    publisher65 = crypto.keypair_from_seed(bytes([12]) * 32, "ML-DSA-65")
    publisher87 = crypto.keypair_from_seed(bytes([13]) * 32, "ML-DSA-87")
    vendor65 = crypto.keypair_from_seed(bytes([14]) * 32, "ML-DSA-65")
    vendor87 = crypto.keypair_from_seed(bytes([15]) * 32, "ML-DSA-87")
    anchor_root = crypto.keypair_from_seed(bytes([16]) * 32, "ML-DSA-65")
    anchor_current = crypto.keypair_from_seed(bytes([17]) * 32, "ML-DSA-65")
    anchor_next = crypto.keypair_from_seed(bytes([18]) * 32, "ML-DSA-87")

    def signed(pair: crypto.KeyPair, payload: dict, payload_type: str) -> dict:
        return crypto.sign(payload, payload_type, pair)

    def trust(pair: crypto.KeyPair) -> dict:
        return {
            "trust_keys": [pair.public_text],
            "required_algs": [pair.alg],
        }

    cases: list[dict] = []

    # -- envelope ---------------------------------------------------------
    ml65 = signed(ML65, PAYLOAD, PAYLOAD_TYPE)
    ml87 = signed(ML87, PAYLOAD, PAYLOAD_TYPE)
    tampered_envelope = copy.deepcopy(ml65)
    tampered_envelope["payload"]["value"] = 66
    alg_swap = copy.deepcopy(ml65)
    alg_swap["sig"]["alg"] = "ML-DSA-87"

    cases += [
        case(
            "envelope/ml-dsa-65-valid",
            "envelope.verify",
            envelope=ml65,
            payload_type=PAYLOAD_TYPE,
            **trust(ML65),
            expected={"ok": True},
        ),
        case(
            "envelope/ml-dsa-87-valid",
            "envelope.verify",
            envelope=ml87,
            payload_type=PAYLOAD_TYPE,
            **trust(ML87),
            expected={"ok": True},
        ),
        case(
            "envelope/ml-dsa-65-tampered",
            "envelope.verify",
            envelope=tampered_envelope,
            payload_type=PAYLOAD_TYPE,
            **trust(ML65),
            expected={"error": "signature_invalid"},
        ),
        case(
            "envelope/ml-dsa-65-wrong-policy",
            "envelope.verify",
            envelope=ml65,
            payload_type=PAYLOAD_TYPE,
            trust_keys=[ML65.public_text],
            required_algs=["ML-DSA-87"],
            expected={"error": "algorithm_not_allowed"},
        ),
        case(
            "envelope/ml-dsa-65-algorithm-swap",
            "envelope.verify",
            envelope=alg_swap,
            payload_type=PAYLOAD_TYPE,
            **trust(ML65),
            expected={"error": "algorithm_not_allowed"},
        ),
        case(
            "envelope/ml-dsa-65-untrusted-key",
            "envelope.verify",
            envelope=ml65,
            payload_type=PAYLOAD_TYPE,
            trust_keys=[ML87.public_text],
            required_algs=["ML-DSA-65"],
            expected={"error": "untrusted_key"},
        ),
    ]

    # -- credential -------------------------------------------------------
    credential_payload = copy.deepcopy(
        fixture_case("credential.json", "credential/valid")["envelope"]["payload"]
    )
    credential65_payload = copy.deepcopy(credential_payload)
    credential65_payload["key"] = instance65.public_text
    credential65 = signed(issuer65, credential65_payload, models.CREDENTIAL_TYPE)

    credential87_payload = copy.deepcopy(credential_payload)
    credential87_payload["key"] = instance87.public_text
    credential87 = signed(issuer87, credential87_payload, models.CREDENTIAL_TYPE)

    tampered_credential = copy.deepcopy(credential65)
    tampered_credential["payload"]["status"] = "registry:acme/accounts/other"

    cases += [
        case(
            "pq/credential/ml-dsa-65-valid",
            "credential.verify",
            envelope=credential65,
            now=1786000001,
            **trust(issuer65),
            expected={"ok": True},
        ),
        case(
            "pq/credential/ml-dsa-87-valid",
            "credential.verify",
            envelope=credential87,
            now=1786000001,
            **trust(issuer87),
            expected={"ok": True},
        ),
        case(
            "pq/credential/ml-dsa-65-tampered",
            "credential.verify",
            envelope=tampered_credential,
            now=1786000001,
            **trust(issuer65),
            expected={"error": "signature_invalid"},
        ),
        case(
            "pq/credential/ml-dsa-65-wrong-policy",
            "credential.verify",
            envelope=credential65,
            now=1786000001,
            trust_keys=[issuer65.public_text],
            required_algs=["ML-DSA-87"],
            expected={"error": "algorithm_not_allowed"},
        ),
        case(
            "pq/credential/ml-dsa-65-untrusted-key",
            "credential.verify",
            envelope=credential65,
            now=1786000001,
            trust_keys=[issuer87.public_text],
            required_algs=["ML-DSA-65"],
            expected={"error": "untrusted_key"},
        ),
    ]

    # -- grant ------------------------------------------------------------
    grant_payload = copy.deepcopy(fixture_case("delegation.json", "delegation/valid")["parent"])
    grant65 = signed(issuer65, grant_payload, models.GRANT_TYPE)
    cases += [
        case(
            "pq/grant/ml-dsa-65-valid",
            "grant.verify",
            envelope=grant65,
            now=1786000002,
            **trust(issuer65),
            expected={"ok": True},
        )
    ]

    # -- snapshot ---------------------------------------------------------
    snapshot_payload = copy.deepcopy(
        fixture_case("snapshot.json", "snapshot/valid-full")["envelope"]["payload"]
    )
    snapshot65 = signed(registry65, snapshot_payload, models.SNAPSHOT_TYPE)
    snapshot87 = signed(registry87, snapshot_payload, models.SNAPSHOT_TYPE)
    tampered_snapshot = copy.deepcopy(snapshot65)
    tampered_snapshot["payload"]["version"] = 999

    cases += [
        case(
            "pq/snapshot/ml-dsa-65-valid",
            "snapshot.verify",
            envelope=snapshot65,
            now=1786000001,
            **trust(registry65),
            expected={"ok": True},
        ),
        case(
            "pq/snapshot/ml-dsa-87-valid",
            "snapshot.verify",
            envelope=snapshot87,
            now=1786000001,
            **trust(registry87),
            expected={"ok": True},
        ),
        case(
            "pq/snapshot/ml-dsa-65-tampered",
            "snapshot.verify",
            envelope=tampered_snapshot,
            now=1786000001,
            **trust(registry65),
            expected={"error": "registry_signature_invalid"},
        ),
    ]

    # -- proof ------------------------------------------------------------
    proof_case = fixture_case("proof.json", "proof/valid")
    proof_payload = copy.deepcopy(proof_case["envelope"]["payload"])
    proof_payload["credential_hash"] = models.credential_hash(credential65_payload)
    proof65 = signed(instance65, proof_payload, models.PROOF_TYPE)
    cases += [
        case(
            "pq/proof/ml-dsa-65-valid",
            "proof.verify",
            envelope=proof65,
            credential=credential65_payload,
            request=proof_case["request"],
            now=proof_case["now"],
            expected={"ok": True},
        )
    ]

    # -- receipt ----------------------------------------------------------
    receipt_payload = copy.deepcopy(
        fixture_case("receipt.json", "receipt/valid")["envelope"]["payload"]
    )
    receipt65 = signed(gate65, receipt_payload, models.RECEIPT_TYPE)
    receipt87 = signed(gate87, receipt_payload, models.RECEIPT_TYPE)
    cases += [
        case(
            "pq/receipt/ml-dsa-65-valid",
            "receipt.verify",
            envelope=receipt65,
            now=1786000003,
            **trust(gate65),
            expected={"ok": True},
        ),
        case(
            "pq/receipt/ml-dsa-87-valid",
            "receipt.verify",
            envelope=receipt87,
            now=1786000003,
            **trust(gate87),
            expected={"ok": True},
        ),
    ]

    # -- object state -----------------------------------------------------
    object_state_payload = copy.deepcopy(
        fixture_case("object-state.json", "object-state/valid")["envelope"]["payload"]
    )
    object_state65 = signed(connect65, object_state_payload, models.OBJECT_STATE_TYPE)
    cases += [
        case(
            "pq/object-state/ml-dsa-65-valid",
            "object_state.verify",
            envelope=object_state65,
            now=1786000001,
            **trust(connect65),
            expected={"ok": True},
        )
    ]

    # -- attestation ------------------------------------------------------
    attestation_payload = copy.deepcopy(
        fixture_case("attestation.json", "attestation/launcher-meets-launcher")["envelope"][
            "payload"
        ]
    )
    attestation65 = signed(attest65, attestation_payload, models.ATTESTATION_TYPE)
    cases += [
        case(
            "pq/attestation/ml-dsa-65-valid",
            "attestation.verify",
            envelope=attestation65,
            minimum="launcher",
            now=1786000001,
            **trust(attest65),
            expected={"ok": True},
        )
    ]

    # A signature from a key the verifier does not trust must fail even when
    # the payload is otherwise valid.
    cases.append(
        case(
            "pq/receipt/ml-dsa-65-untrusted-key",
            "receipt.verify",
            envelope=receipt65,
            now=1786000003,
            trust_keys=[gate87.public_text],
            required_algs=["ML-DSA-65"],
            expected={"error": "untrusted_key"},
        )
    )

    # -- trust-anchor rotation -------------------------------------------
    anchor_entries = [
        {
            "kid": anchor_current.kid,
            "public_key": anchor_current.public_text,
            "not_before": 1786000000,
            "not_after": 1786003600,
        },
        {
            "kid": anchor_next.kid,
            "public_key": anchor_next.public_text,
            "not_before": 1786000000,
        },
    ]
    anchor_set = anchors.sign(
        "authority:acme",
        anchor_entries,
        anchor_root,
        issued_at=1786000000,
    )
    tampered_anchor_set = copy.deepcopy(anchor_set)
    tampered_anchor_set["payload"]["anchors"][0]["not_after"] = 1786009999
    cases += [
        case(
            "pq/trust-anchor-set/ml-dsa-65-valid",
            "trust_anchor_set.verify",
            envelope=anchor_set,
            now=1786000001,
            issuer="authority:acme",
            **trust(anchor_root),
            expected={"ok": True},
        ),
        case(
            "pq/trust-anchor-set/ml-dsa-65-tampered",
            "trust_anchor_set.verify",
            envelope=tampered_anchor_set,
            now=1786000001,
            **trust(anchor_root),
            expected={"error": "signature_invalid"},
        ),
        case(
            "pq/trust-anchor-set/ml-dsa-65-wrong-issuer",
            "trust_anchor_set.verify",
            envelope=anchor_set,
            now=1786000001,
            issuer="authority:other",
            **trust(anchor_root),
            expected={"error": "trust_anchor_set_invalid"},
        ),
    ]

    # -- hardware quote ---------------------------------------------------
    quote_payload = {
        "type": models.HARDWARE_QUOTE_TYPE,
        "definition_digest": "sha256:" + "ab" * 32,
        "environment_digest": "sha256:" + "cd" * 32,
        "instance": "instance:run-01",
        "nonce": "nonce-proof-0001",
        "measured_at": 1786000001,
        "strength": "hardware",
        "vendor": "vendor:acme",
        "ext": {},
    }
    quote65 = signed(vendor65, quote_payload, models.HARDWARE_QUOTE_TYPE)
    quote87 = signed(vendor87, quote_payload, models.HARDWARE_QUOTE_TYPE)
    tampered_quote = copy.deepcopy(quote65)
    tampered_quote["payload"]["instance"] = "instance:other"

    cases += [
        case(
            "pq/hardware-quote/ml-dsa-65-valid",
            "hardware_quote.verify",
            envelope=quote65,
            minimum="hardware",
            now=1786000002,
            definition_digest=quote_payload["definition_digest"],
            instance=quote_payload["instance"],
            nonce=quote_payload["nonce"],
            **trust(vendor65),
            expected={"ok": True},
        ),
        case(
            "pq/hardware-quote/ml-dsa-87-valid",
            "hardware_quote.verify",
            envelope=quote87,
            minimum="hardware",
            now=1786000002,
            definition_digest=quote_payload["definition_digest"],
            instance=quote_payload["instance"],
            nonce=quote_payload["nonce"],
            **trust(vendor87),
            expected={"ok": True},
        ),
        case(
            "pq/hardware-quote/ml-dsa-65-tampered",
            "hardware_quote.verify",
            envelope=tampered_quote,
            minimum="hardware",
            now=1786000002,
            **trust(vendor65),
            expected={"error": "signature_invalid"},
        ),
        case(
            "pq/hardware-quote/ml-dsa-65-wrong-nonce",
            "hardware_quote.verify",
            envelope=quote65,
            minimum="hardware",
            now=1786000002,
            nonce="nonce-other-0001",
            **trust(vendor65),
            expected={"error": "attestation_invalid"},
        ),
        case(
            "pq/hardware-quote/ml-dsa-65-wrong-definition",
            "hardware_quote.verify",
            envelope=quote65,
            minimum="hardware",
            now=1786000002,
            definition_digest="sha256:" + "ef" * 32,
            **trust(vendor65),
            expected={"error": "attestation_invalid"},
        ),
    ]

    # -- definition publisher --------------------------------------------
    base_definition = {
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
    }
    signed_definition = publisher.record(base_definition, publisher65)
    tampered_definition = copy.deepcopy(signed_definition)
    tampered_definition["digest"] = "sha256:" + "cd" * 32
    wrong_publisher = copy.deepcopy(signed_definition)
    wrong_publisher["publisher_key"] = publisher87.public_text

    cases += [
        case(
            "pq/definition/publisher-ml-dsa-65-valid",
            "definition.publisher_verify",
            definition=signed_definition,
            trust_keys=[publisher65.public_text],
            required_algs=["ML-DSA-65"],
            expected={"ok": True},
        ),
        case(
            "pq/definition/publisher-ml-dsa-65-embedded-key",
            "definition.publisher_verify",
            definition=signed_definition,
            expected={"ok": True},
        ),
        case(
            "pq/definition/publisher-ml-dsa-65-missing",
            "definition.publisher_verify",
            definition=base_definition,
            expected={"error": "definition_publisher_missing"},
        ),
        case(
            "pq/definition/publisher-ml-dsa-65-tampered",
            "definition.publisher_verify",
            definition=tampered_definition,
            trust_keys=[publisher65.public_text],
            required_algs=["ML-DSA-65"],
            expected={"error": "signature_invalid"},
        ),
        case(
            "pq/definition/publisher-ml-dsa-87-wrong-publisher",
            "definition.publisher_verify",
            definition=wrong_publisher,
            trust_keys=[publisher87.public_text],
            required_algs=["ML-DSA-87"],
            expected={"error": "signature_invalid"},
        ),
    ]

    write_document("pq.json", cases)
    PACKAGE_FIXTURES.mkdir(parents=True, exist_ok=True)
    shutil.copy2(FIXTURES / "pq.json", PACKAGE_FIXTURES / "pq.json")
    print("synced pq.json to packaged fixtures")


if __name__ == "__main__":
    main()
