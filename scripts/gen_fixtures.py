"""Generate the normative conformance fixtures.

The script is checked in so the fixtures are reproducible. ML-DSA signatures
are randomized, so the emitted envelopes are a fixed snapshot. Independent
implementations verify the envelopes with their own crypto and canonical JSON;
they do not need this script.

Run from the repository root::

    uv run python scripts/gen_fixtures.py
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from agent_trust import crypto, merkle, models
from agent_trust.core.deny import DenyReason

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "spec" / "fixtures"
PACKAGE_FIXTURES = ROOT / "src" / "agent_trust" / "conformance" / "fixtures"
SUITE = "agent-trust/v0.1"

T0 = 1_786_000_000
CREDENTIAL_TTL = 900
GRANT_TTL = 3600
SNAPSHOT_TTL = 60
PROOF_TTL = 30
RECEIPT_TTL = 60

SEEDS = {
    "issuer": bytes(range(32)),
    "registry": bytes(range(32, 64)),
    "instance": bytes(range(1, 33)),
    "gate": bytes(range(64, 96)),
    "connect": bytes(range(160, 192)),
    "attest": bytes(range(192, 224)),
    "attacker": bytes(range(96, 128)),
    "other_instance": bytes(range(128, 160)),
}
KEYS = {name: crypto.keypair_from_seed(seed, "ML-DSA-65") for name, seed in SEEDS.items()}


def sign(payload: dict, payload_type: str, key_name: str) -> dict:
    return crypto.sign(payload, payload_type, KEYS[key_name])


def case(case_id: str, kind: str, **fields) -> dict:
    return {"id": case_id, "kind": kind, **fields}


def write_document(name: str, cases: list[dict]) -> None:
    path = FIXTURES / name
    path.write_text(
        json.dumps({"suite": SUITE, "cases": cases}, indent=2, sort_keys=True, ensure_ascii=False)
        + "\n",
        encoding="utf-8",
    )
    print(f"wrote {path.relative_to(ROOT)} ({len(cases)} cases)")


def write_keys() -> None:
    keys = {
        name: {
            "seed": seed.hex(),
            "public_key": KEYS[name].public_text,
            "kid": KEYS[name].kid,
        }
        for name, seed in SEEDS.items()
    }
    path = FIXTURES / "keys.json"
    path.write_text(
        json.dumps({"suite": SUITE, "keys": keys}, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(f"wrote {path.relative_to(ROOT)} ({len(keys)} keys)")


def canonical_cases() -> list[dict]:
    cases = [
        case(
            "canonical/sorted-keys",
            "canonical.encode",
            value={"b": 1, "a": 2},
            expected='{"a":2,"b":1}',
        ),
        case(
            "canonical/nested",
            "canonical.encode",
            value={"z": None, "a": [True, False], "n": {"y": 2, "x": 1}},
            expected='{"a":[true,false],"n":{"x":1,"y":2},"z":null}',
        ),
        case(
            "canonical/nfc",
            "canonical.encode",
            value={"caf\u00e9": "caf\u00e9"},
            expected='{"caf\u00e9":"caf\u00e9"}',
        ),
        case(
            "canonical/escapes",
            "canonical.encode",
            value={"text": 'quote"slash\\tab\tnewline\n'},
            expected='{"text":"quote\\"slash\\\\tab\\tnewline\\n"}',
        ),
        case(
            "canonical/decode",
            "canonical.decode",
            input='{"b": 1, "a": 2}',
            expected={"a": 2, "b": 1},
        ),
        case(
            "canonical/reencode",
            "canonical.reencode",
            input=' { "b" : 1, "a" : 2 } ',
            expected='{"a":2,"b":1}',
        ),
        case(
            "canonical/is-canonical-true",
            "canonical.is_canonical",
            input='{"a":2,"b":1}',
            expected=True,
        ),
        case(
            "canonical/is-canonical-false",
            "canonical.is_canonical",
            input='{"b":1,"a":2}',
            expected=False,
        ),
        case(
            "canonical/reject-float",
            "canonical.decode",
            input="1.5",
            expect_error=str(DenyReason.CANONICAL_JSON_INVALID),
        ),
        case(
            "canonical/reject-duplicate-key",
            "canonical.decode",
            input='{"a":1,"a":2}',
            expect_error=str(DenyReason.CANONICAL_JSON_INVALID),
        ),
        case(
            "canonical/reject-non-nfc",
            "canonical.decode",
            input='"e\u0301"',
            expect_error=str(DenyReason.CANONICAL_JSON_INVALID),
        ),
        case(
            "canonical/reject-unsafe-int",
            "canonical.decode",
            input="9007199254740992",
            expect_error=str(DenyReason.CANONICAL_JSON_INVALID),
        ),
        case(
            "canonical/reject-nan",
            "canonical.decode",
            input="NaN",
            expect_error=str(DenyReason.CANONICAL_JSON_INVALID),
        ),
        case(
            "canonical/reject-bom",
            "canonical.decode",
            input="\ufeff{}",
            expect_error=str(DenyReason.CANONICAL_JSON_INVALID),
        ),
        case(
            "canonical/reject-lone-surrogate",
            "canonical.decode",
            input='"\\ud800"',
            expect_error=str(DenyReason.CANONICAL_JSON_INVALID),
        ),
        case(
            "canonical/reject-encode-float",
            "canonical.encode",
            value=1.0,
            expect_error=str(DenyReason.CANONICAL_JSON_INVALID),
        ),
        case(
            "canonical/reject-encode-non-nfc",
            "canonical.encode",
            value="e\u0301",
            expect_error=str(DenyReason.CANONICAL_JSON_INVALID),
        ),
    ]
    return cases


def scope_cases() -> list[dict]:
    cases = [
        case(
            "scope/covers-single-star",
            "scope.covers",
            parent={"action": "github.issue.read", "resource": "repo:acme/*"},
            child={"action": "github.issue.read", "resource": "repo:acme/widgets"},
            expected=True,
        ),
        case(
            "scope/covers-double-star",
            "scope.covers",
            parent={"action": "github.issue.read", "resource": "repo:acme/**"},
            child={"action": "github.issue.read", "resource": "repo:acme/widgets/comments"},
            expected=True,
        ),
        case(
            "scope/double-star-matches-zero-segments",
            "scope.covers",
            parent={"action": "github.issue.read", "resource": "repo:acme/**"},
            child={"action": "github.issue.read", "resource": "repo:acme"},
            expected=True,
        ),
        case(
            "scope/single-star-does-not-cross-segments",
            "scope.covers",
            parent={"action": "github.issue.read", "resource": "repo:acme/*"},
            child={"action": "github.issue.read", "resource": "repo:acme/widgets/comments"},
            expected=False,
        ),
        case(
            "scope/single-star-does-not-cover-double-star",
            "scope.covers",
            parent={"action": "github.issue.read", "resource": "repo:acme/*"},
            child={"action": "github.issue.read", "resource": "repo:acme/**"},
            expected=False,
        ),
        case(
            "scope/action-wildcard",
            "scope.covers",
            parent={"action": "*", "resource": "repo:acme/**"},
            child={"action": "github.issue.read", "resource": "repo:acme/widgets"},
            expected=True,
        ),
        case(
            "scope/scheme-mismatch",
            "scope.covers",
            parent={"action": "github.issue.read", "resource": "repo:acme/*"},
            child={"action": "github.issue.read", "resource": "issue:acme/widgets"},
            expected=False,
        ),
        case(
            "scope/matches-concrete",
            "scope.matches",
            capability={"action": "github.issue.read", "resource": "repo:acme/**"},
            action="github.issue.read",
            resource="repo:acme/widgets",
            expected=True,
        ),
        case(
            "scope/matches-wrong-action",
            "scope.matches",
            capability={"action": "github.issue.read", "resource": "repo:acme/**"},
            action="github.issue.write",
            resource="repo:acme/widgets",
            expected=False,
        ),
        case(
            "scope/subset-valid",
            "scope.subset",
            parent={
                "capabilities": [{"action": "github.issue.read", "resource": "repo:acme/**"}],
                "constraints": {"tokens": 1000},
            },
            child={
                "capabilities": [{"action": "github.issue.read", "resource": "repo:acme/*"}],
                "constraints": {"tokens": 500},
            },
            expected=True,
        ),
        case(
            "scope/subset-widen",
            "scope.subset",
            parent={
                "capabilities": [{"action": "github.issue.read", "resource": "repo:acme/*"}],
                "constraints": {"tokens": 1000},
            },
            child={
                "capabilities": [{"action": "github.issue.read", "resource": "repo:**"}],
                "constraints": {"tokens": 500},
            },
            expected=False,
        ),
        case(
            "scope/subset-constraint-widen",
            "scope.subset",
            parent={
                "capabilities": [{"action": "github.issue.read", "resource": "repo:acme/**"}],
                "constraints": {"tokens": 1000},
            },
            child={
                "capabilities": [{"action": "github.issue.read", "resource": "repo:acme/*"}],
                "constraints": {"tokens": 1500},
            },
            expected=False,
        ),
        case(
            "scope/subset-missing-constraint",
            "scope.subset",
            parent={
                "capabilities": [{"action": "github.issue.read", "resource": "repo:acme/**"}],
                "constraints": {"tokens": 1000},
            },
            child={
                "capabilities": [{"action": "github.issue.read", "resource": "repo:acme/*"}],
                "constraints": {},
            },
            expected=False,
        ),
        case(
            "scope/effective",
            "scope.effective",
            signed={
                "capabilities": [{"action": "github.issue.read", "resource": "repo:acme/**"}],
                "constraints": {"tokens": 1000},
            },
            registry={
                "capabilities": [{"action": "github.issue.read", "resource": "repo:acme/widgets"}],
                "constraints": {"tokens": 500},
            },
            ceiling={
                "capabilities": [{"action": "*", "resource": "repo:**"}],
                "constraints": {"tokens": 2000},
            },
            expected={
                "capabilities": [{"action": "github.issue.read", "resource": "repo:acme/widgets"}],
                "constraints": {"tokens": 500},
            },
        ),
        case(
            "scope/reject-double-star-not-final",
            "scope.covers",
            parent={"action": "github.issue.read", "resource": "repo:**/widgets"},
            child={"action": "github.issue.read", "resource": "repo:acme/widgets"},
            expect_error="scope_invalid",
        ),
    ]
    return cases


def merkle_cases() -> list[dict]:
    d11 = "sha256:" + "11" * 32
    d22 = "sha256:" + "22" * 32
    d33 = "sha256:" + "33" * 32
    d44 = "sha256:" + "44" * 32
    d55 = "sha256:" + "55" * 32
    leaves = [d11, d22, d33, d44, d55]

    def proof(index: int) -> list[dict]:
        return [
            {"side": step.side, "hash": step.hash} for step in merkle.merkle_proof(leaves, index)
        ]

    cases = [
        case("merkle/root-empty", "merkle.root", leaves=[], expected=merkle.EMPTY_ROOT),
        case("merkle/root-one", "merkle.root", leaves=[d11], expected=merkle.merkle_root([d11])),
        case(
            "merkle/root-two",
            "merkle.root",
            leaves=[d11, d22],
            expected=merkle.merkle_root([d11, d22]),
        ),
        case(
            "merkle/root-three",
            "merkle.root",
            leaves=leaves[:3],
            expected=merkle.merkle_root(leaves[:3]),
        ),
        case("merkle/root-five", "merkle.root", leaves=leaves, expected=merkle.merkle_root(leaves)),
        case("merkle/proof-index-0", "merkle.proof", leaves=leaves, index=0, expected=proof(0)),
        case("merkle/proof-index-2", "merkle.proof", leaves=leaves, index=2, expected=proof(2)),
        case("merkle/proof-index-4", "merkle.proof", leaves=leaves, index=4, expected=proof(4)),
        case(
            "merkle/verify-true",
            "merkle.verify",
            leaf=d11,
            proof=proof(0),
            root=merkle.merkle_root(leaves),
            expected=True,
        ),
        case(
            "merkle/verify-false",
            "merkle.verify",
            leaf=d11,
            proof=proof(0),
            root="sha256:" + "00" * 32,
            expected=False,
        ),
    ]
    return cases


def envelope_cases() -> list[dict]:
    payload = {"type": "agent-trust.test.payload.v1", "value": 42}
    envelope = sign(payload, "agent-trust.test.payload.v1", "issuer")

    untrusted = sign(payload, "agent-trust.test.payload.v1", "attacker")

    from copy import deepcopy

    tampered = deepcopy(envelope)
    tampered["payload"]["value"] = 43

    wrong_alg = deepcopy(envelope)
    wrong_alg["sig"]["alg"] = "RS256"

    crit = deepcopy(envelope)
    crit["sig"]["crit"] = ["exp"]

    malformed = deepcopy(envelope)
    malformed["extra"] = True

    return [
        case(
            "envelope/valid",
            "envelope.verify",
            envelope=envelope,
            payload_type="agent-trust.test.payload.v1",
            trust=["issuer"],
            expected={"ok": True},
        ),
        case(
            "envelope/wrong-type",
            "envelope.verify",
            envelope=envelope,
            payload_type="agent-trust.test.other.v1",
            trust=["issuer"],
            expected={"error": str(DenyReason.PAYLOAD_TYPE_MISMATCH)},
        ),
        case(
            "envelope/untrusted-kid",
            "envelope.verify",
            envelope=untrusted,
            payload_type="agent-trust.test.payload.v1",
            trust=["issuer"],
            expected={"error": str(DenyReason.UNTRUSTED_KEY)},
        ),
        case(
            "envelope/tampered",
            "envelope.verify",
            envelope=tampered,
            payload_type="agent-trust.test.payload.v1",
            trust=["issuer"],
            expected={"error": str(DenyReason.SIGNATURE_INVALID)},
        ),
        case(
            "envelope/unknown-alg",
            "envelope.verify",
            envelope=wrong_alg,
            payload_type="agent-trust.test.payload.v1",
            trust=["issuer"],
            expected={"error": str(DenyReason.ALGORITHM_NOT_ALLOWED)},
        ),
        case(
            "envelope/critical-extension",
            "envelope.verify",
            envelope=crit,
            payload_type="agent-trust.test.payload.v1",
            trust=["issuer"],
            expected={"error": str(DenyReason.UNSUPPORTED_CRITICAL_EXTENSION)},
        ),
        case(
            "envelope/malformed",
            "envelope.verify",
            envelope=malformed,
            payload_type="agent-trust.test.payload.v1",
            trust=["issuer"],
            expected={"error": str(DenyReason.ENVELOPE_INVALID)},
        ),
    ]


def credential_payload() -> dict:
    return {
        "type": models.CREDENTIAL_TYPE,
        "iss": "authority:acme",
        "sub": {
            "principal": "principal:ian@acme",
            "account": "account:deploy-bot",
            "definition": "sha256:" + "00" * 32,
            "instance": "instance:run-01",
        },
        "key": KEYS["instance"].public_text,
        "attestation": "launcher",
        "status": "registry:acme/accounts/deploy-bot",
        "grant": "grant:g1",
        "iat": T0,
        "exp": T0 + CREDENTIAL_TTL,
        "nonce": "nonce-credential-01",
        "ext": {},
    }


def credential_cases(payload: dict) -> list[dict]:
    envelope = sign(payload, models.CREDENTIAL_TYPE, "issuer")
    trust = ["issuer"]

    expired = {"now": T0 + CREDENTIAL_TTL}
    not_yet = {"now": T0 - 1}

    bad_payload = dict(payload)
    bad_payload["attestation"] = "root"

    return [
        case(
            "credential/valid",
            "credential.verify",
            envelope=envelope,
            trust=trust,
            now=T0 + 1,
            expected={"ok": True},
        ),
        case(
            "credential/expired",
            "credential.verify",
            envelope=envelope,
            trust=trust,
            expected={"error": str(DenyReason.CREDENTIAL_EXPIRED)},
            **expired,
        ),
        case(
            "credential/not-yet-valid",
            "credential.verify",
            envelope=envelope,
            trust=trust,
            expected={"error": str(DenyReason.CREDENTIAL_NOT_YET_VALID)},
            **not_yet,
        ),
        case(
            "credential/untrusted",
            "credential.verify",
            envelope=envelope,
            trust=["attacker"],
            now=T0 + 1,
            expected={"error": str(DenyReason.UNTRUSTED_KEY)},
        ),
        case(
            "credential/invalid-model",
            "credential.verify",
            envelope=sign(bad_payload, models.CREDENTIAL_TYPE, "issuer"),
            trust=trust,
            now=T0 + 1,
            expected={"error": str(DenyReason.CREDENTIAL_INVALID)},
        ),
        case(
            "credential/tampered",
            "credential.verify",
            envelope=_tamper(envelope, "nonce", "nonce-credential-02"),
            trust=trust,
            now=T0 + 1,
            expected={"error": str(DenyReason.SIGNATURE_INVALID)},
        ),
        case(
            "credential/hash",
            "models.credential_hash",
            value=payload,
            expected=models.credential_hash(payload),
        ),
    ]


def entities() -> list[dict]:
    principal = {
        "kind": "principal",
        "id": "principal:ian@acme",
        "org": "acme",
        "status": "active",
        "version": 1,
        "ext": {},
    }
    account = {
        "kind": "account",
        "id": "account:deploy-bot",
        "principal_id": "principal:ian@acme",
        "handle": "deploy-bot@open-refinery.agent",
        "scope_ceiling": {
            "capabilities": [{"action": "github.issue.read", "resource": "repo:acme/**"}],
            "constraints": {"tokens": 1000},
        },
        "status": "active",
        "version": 1,
        "ext": {},
    }
    definition = {
        "kind": "definition",
        "id": "definition:deploy-bot@1",
        "account_id": "account:deploy-bot",
        "name": "deploy-bot",
        "harness": "open-refinery",
        "revision": 1,
        "digest": "sha256:" + "ab" * 32,
        "status": "published",
        "version": 1,
        "ext": {},
    }
    instance = {
        "kind": "instance",
        "id": "instance:run-01",
        "definition_id": "definition:deploy-bot@1",
        "key": KEYS["instance"].public_text,
        "launched_at": T0,
        "expires_at": T0 + 86400,
        "attestation": "launcher",
        "status": "active",
        "version": 1,
        "ext": {},
    }
    grant = {
        "kind": "grant",
        "id": "grant:g1",
        "account_id": "account:deploy-bot",
        "scope": {
            "capabilities": [{"action": "github.issue.read", "resource": "repo:acme/**"}],
            "constraints": {"tokens": 1000},
        },
        "budget": {"tokens": 1000},
        "delegation_depth": 2,
        "parent_id": None,
        "delegable_to": ["account:child-bot"],
        "iat": T0,
        "exp": T0 + GRANT_TTL,
        "min_registry_version": 1,
        "status": "active",
        "version": 1,
        "ext": {},
    }
    return [principal, account, definition, instance, grant]


def _tamper(envelope: dict, field: str, value) -> dict:
    from copy import deepcopy

    copy = deepcopy(envelope)
    copy["payload"][field] = value
    return copy


def _snapshot(
    entries: list[dict],
    *,
    version: int = 1,
    issued_at: int = T0,
    expires_at: int = T0 + SNAPSHOT_TTL,
    entity_count: int | None = None,
    root: str | None = None,
    proofs: dict[str, list[dict]] | None = None,
) -> tuple[dict, str]:
    ordered = sorted(entries, key=lambda entry: entry["id"])
    leaves = merkle.leaves_for([(entry["id"], entry["hash"]) for entry in ordered])
    computed_root = root if root is not None else merkle.merkle_root(leaves)
    snapshot_entries = []
    for entry in ordered:
        item = {"id": entry["id"], "entity": entry["entity"], "hash": entry["hash"]}
        if proofs is not None:
            item["proof"] = proofs.get(entry["id"])
        snapshot_entries.append(item)
    payload = {
        "type": models.SNAPSHOT_TYPE,
        "registry_id": "registry:acme",
        "version": version,
        "prev_version": version - 1,
        "prev_root": merkle.EMPTY_ROOT if version == 1 else "sha256:" + "99" * 32,
        "issued_at": issued_at,
        "expires_at": expires_at,
        "entity_count": entity_count if entity_count is not None else len(ordered),
        "entities": snapshot_entries,
        "merkle_root": computed_root,
        "event_seq": version,
        "event_hash": "sha256:" + "aa" * 32,
    }
    return payload, computed_root


def snapshot_cases() -> list[dict]:
    raw_entities = entities()
    entries = [
        {"id": entity["id"], "entity": entity, "hash": models.entity_hash(entity)}
        for entity in raw_entities
    ]
    full_payload, full_root = _snapshot(entries)
    full_envelope = sign(full_payload, models.SNAPSHOT_TYPE, "registry")
    trust = ["registry"]

    # Partial read: keep two entities but sign the full root and include proofs.
    ordered = sorted(entries, key=lambda entry: entry["id"])
    leaves = merkle.leaves_for([(entry["id"], entry["hash"]) for entry in ordered])
    proof_by_id = {
        entry["id"]: [
            {"side": step.side, "hash": step.hash} for step in merkle.merkle_proof(leaves, index)
        ]
        for index, entry in enumerate(ordered)
    }
    partial_entries = [
        entry
        for entry in ordered
        if entry["id"] in {"account:deploy-bot", "definition:deploy-bot@1"}
    ]
    partial_payload, _ = _snapshot(
        partial_entries,
        entity_count=len(ordered),
        root=full_root,
        proofs={entry["id"]: proof_by_id[entry["id"]] for entry in partial_entries},
    )
    partial_envelope = sign(partial_payload, models.SNAPSHOT_TYPE, "registry")

    missing_proof_payload, _ = _snapshot(
        partial_entries,
        entity_count=len(ordered),
        root=full_root,
        proofs={entry["id"]: None for entry in partial_entries},
    )
    missing_proof_envelope = sign(missing_proof_payload, models.SNAPSHOT_TYPE, "registry")

    bad_proof_payload, _ = _snapshot(
        partial_entries,
        entity_count=len(ordered),
        root=full_root,
        proofs={entry["id"]: proof_by_id[entry["id"]] for entry in partial_entries},
    )
    bad_proof_payload["entities"][0]["proof"][0]["hash"] = "sha256:" + "ee" * 32
    bad_proof_envelope = sign(bad_proof_payload, models.SNAPSHOT_TYPE, "registry")

    # A wrong entity hash: change the entry hash, then build the root from it.
    wrong_entity_entries = [dict(entry) for entry in entries]
    wrong_entity_entries[1]["hash"] = "sha256:" + "ef" * 32
    wrong_entity_payload, _ = _snapshot(wrong_entity_entries)
    wrong_entity_envelope = sign(wrong_entity_payload, models.SNAPSHOT_TYPE, "registry")

    bad_root_payload, _ = _snapshot(entries, root="sha256:" + "bb" * 32)
    bad_root_envelope = sign(bad_root_payload, models.SNAPSHOT_TYPE, "registry")

    ttl_payload, _ = _snapshot(entries, expires_at=T0 + 120)
    ttl_envelope = sign(ttl_payload, models.SNAPSHOT_TYPE, "registry")

    wrong_key_envelope = sign(full_payload, models.SNAPSHOT_TYPE, "issuer")

    return [
        case(
            "snapshot/valid-full",
            "snapshot.verify",
            envelope=full_envelope,
            trust=trust,
            now=T0 + 1,
            expected={"ok": True},
        ),
        case(
            "snapshot/valid-partial",
            "snapshot.verify",
            envelope=partial_envelope,
            trust=trust,
            now=T0 + 1,
            expected={"ok": True},
        ),
        case(
            "snapshot/expired",
            "snapshot.verify",
            envelope=full_envelope,
            trust=trust,
            now=T0 + SNAPSHOT_TTL,
            expected={"error": str(DenyReason.SNAPSHOT_STALE)},
        ),
        case(
            "snapshot/not-yet-valid",
            "snapshot.verify",
            envelope=full_envelope,
            trust=trust,
            now=T0 - 1,
            expected={"error": str(DenyReason.SNAPSHOT_NOT_YET_VALID)},
        ),
        case(
            "snapshot/min-version",
            "snapshot.verify",
            envelope=full_envelope,
            trust=trust,
            now=T0 + 1,
            min_version=2,
            expected={"error": str(DenyReason.SNAPSHOT_TOO_OLD)},
        ),
        case(
            "snapshot/max-age",
            "snapshot.verify",
            envelope=full_envelope,
            trust=trust,
            now=T0 + 31,
            max_age=30,
            expected={"error": str(DenyReason.SNAPSHOT_STALE)},
        ),
        case(
            "snapshot/max-ttl",
            "snapshot.verify",
            envelope=ttl_envelope,
            trust=trust,
            now=T0 + 1,
            max_ttl=30,
            expected={"error": str(DenyReason.SNAPSHOT_TTL_TOO_LONG)},
        ),
        case(
            "snapshot/rollback",
            "snapshot.verify",
            envelope=full_envelope,
            trust=trust,
            now=T0 + 1,
            last_seen={"registry_id": "registry:acme", "version": 2, "merkle_root": full_root},
            expected={"error": str(DenyReason.REGISTRY_ROLLBACK)},
        ),
        case(
            "snapshot/equivocation",
            "snapshot.verify",
            envelope=full_envelope,
            trust=trust,
            now=T0 + 1,
            last_seen={
                "registry_id": "registry:acme",
                "version": 1,
                "merkle_root": "sha256:" + "cc" * 32,
            },
            expected={"error": str(DenyReason.REGISTRY_EQUIVOCATION)},
        ),
        case(
            "snapshot/registry-mismatch",
            "snapshot.verify",
            envelope=full_envelope,
            trust=trust,
            now=T0 + 1,
            last_seen={"registry_id": "registry:other", "version": 1, "merkle_root": full_root},
            expected={"error": str(DenyReason.REGISTRY_MISMATCH)},
        ),
        case(
            "snapshot/wrong-key",
            "snapshot.verify",
            envelope=wrong_key_envelope,
            trust=trust,
            now=T0 + 1,
            expected={"error": str(DenyReason.REGISTRY_SIGNATURE_INVALID)},
        ),
        case(
            "snapshot/entity-hash-mismatch",
            "snapshot.verify",
            envelope=wrong_entity_envelope,
            trust=trust,
            now=T0 + 1,
            expected={"error": str(DenyReason.ENTITY_HASH_MISMATCH)},
        ),
        case(
            "snapshot/root-mismatch",
            "snapshot.verify",
            envelope=bad_root_envelope,
            trust=trust,
            now=T0 + 1,
            expected={"error": str(DenyReason.MERKLE_ROOT_MISMATCH)},
        ),
        case(
            "snapshot/missing-proof",
            "snapshot.verify",
            envelope=missing_proof_envelope,
            trust=trust,
            now=T0 + 1,
            expected={"error": str(DenyReason.MERKLE_PROOF_INVALID)},
        ),
        case(
            "snapshot/bad-proof",
            "snapshot.verify",
            envelope=bad_proof_envelope,
            trust=trust,
            now=T0 + 1,
            expected={"error": str(DenyReason.MERKLE_PROOF_INVALID)},
        ),
        case(
            "snapshot/tampered",
            "snapshot.verify",
            envelope=_tamper(full_envelope, "version", 2),
            trust=trust,
            now=T0 + 1,
            expected={"error": str(DenyReason.REGISTRY_SIGNATURE_INVALID)},
        ),
    ]


def proof_cases(credential: dict) -> list[dict]:
    request = {
        "action": "github.issue.read",
        "resource": "repo:acme/widgets",
        "input_hash": "sha256:" + "55" * 32,
    }
    base = {
        "type": models.PROOF_TYPE,
        "credential_hash": models.credential_hash(credential),
        "action": request["action"],
        "resource": request["resource"],
        "input_hash": request["input_hash"],
        "nonce": "nonce-proof-0001",
        "iat": T0 + 1,
        "exp": T0 + 1 + PROOF_TTL,
        "ext": {},
    }
    envelope = sign(base, models.PROOF_TYPE, "instance")

    wrong_request = dict(request)
    wrong_request["resource"] = "repo:acme/other"

    wrong_hash = dict(base)
    wrong_hash["credential_hash"] = "sha256:" + "dd" * 32
    wrong_hash_envelope = sign(wrong_hash, models.PROOF_TYPE, "instance")

    wrong_key_envelope = sign(base, models.PROOF_TYPE, "attacker")

    long_proof = dict(base)
    long_proof["exp"] = base["iat"] + 100
    long_proof_envelope = sign(long_proof, models.PROOF_TYPE, "instance")

    bad_credential = dict(credential)
    bad_credential["attestation"] = "root"

    return [
        case(
            "proof/valid",
            "proof.verify",
            envelope=envelope,
            credential=credential,
            request=request,
            now=T0 + 2,
            expected={"ok": True},
        ),
        case(
            "proof/expired",
            "proof.verify",
            envelope=envelope,
            credential=credential,
            request=request,
            now=T0 + 1 + PROOF_TTL,
            expected={"error": str(DenyReason.PROOF_EXPIRED)},
        ),
        case(
            "proof/not-yet-valid",
            "proof.verify",
            envelope=envelope,
            credential=credential,
            request=request,
            now=T0,
            expected={"error": str(DenyReason.PROOF_NOT_YET_VALID)},
        ),
        case(
            "proof/binding-mismatch",
            "proof.verify",
            envelope=envelope,
            credential=credential,
            request=wrong_request,
            now=T0 + 2,
            expected={"error": str(DenyReason.PROOF_BINDING_MISMATCH)},
        ),
        case(
            "proof/wrong-credential-hash",
            "proof.verify",
            envelope=wrong_hash_envelope,
            credential=credential,
            request=request,
            now=T0 + 2,
            expected={"error": str(DenyReason.PROOF_BINDING_MISMATCH)},
        ),
        case(
            "proof/wrong-key",
            "proof.verify",
            envelope=wrong_key_envelope,
            credential=credential,
            request=request,
            now=T0 + 2,
            expected={"error": str(DenyReason.PROOF_KEY_MISMATCH)},
        ),
        case(
            "proof/max-ttl",
            "proof.verify",
            envelope=long_proof_envelope,
            credential=credential,
            request=request,
            now=T0 + 2,
            max_ttl=10,
            expected={"error": str(DenyReason.PROOF_INVALID)},
        ),
        case(
            "proof/invalid-credential",
            "proof.verify",
            envelope=envelope,
            credential=bad_credential,
            request=request,
            now=T0 + 2,
            expected={"error": str(DenyReason.CREDENTIAL_INVALID)},
        ),
    ]


def grant_payload() -> dict:
    return {
        "type": models.GRANT_TYPE,
        "id": "grant:parent",
        "account": "account:parent-bot",
        "scope": {
            "capabilities": [{"action": "github.issue.read", "resource": "repo:acme/**"}],
            "constraints": {"tokens": 1000},
        },
        "budget": {"tokens": 1000},
        "delegation_depth": 2,
        "parent": None,
        "delegable_to": ["account:child-bot"],
        "min_registry_version": 1,
        "iat": T0,
        "exp": T0 + GRANT_TTL,
        "nonce": "nonce-grant-parent",
        "ext": {},
    }


def child_grant(parent_grant: dict, **overrides) -> dict:
    child = {
        "type": models.GRANT_TYPE,
        "id": "grant:child",
        "account": "account:child-bot",
        "scope": {
            "capabilities": [{"action": "github.issue.read", "resource": "repo:acme/*"}],
            "constraints": {"tokens": 500},
        },
        "budget": {"tokens": 500},
        "delegation_depth": 1,
        "parent": parent_grant["id"],
        "delegable_to": [],
        "min_registry_version": 1,
        "iat": T0 + 1,
        "exp": T0 + 3000,
        "nonce": "nonce-grant-child-1",
        "ext": {},
    }
    child.update(overrides)
    return child


def delegation_cases() -> list[dict]:
    parent = grant_payload()
    valid_child = child_grant(parent)

    def variant(**overrides) -> dict:
        return child_grant(parent, **overrides)

    return [
        case(
            "delegation/valid",
            "delegation.verify",
            parent=parent,
            child=valid_child,
            now=T0 + 2,
            expected={"ok": True},
        ),
        case(
            "delegation/scope-widen",
            "delegation.verify",
            parent=parent,
            child=variant(
                scope={
                    "capabilities": [{"action": "github.issue.read", "resource": "repo:**"}],
                    "constraints": {"tokens": 500},
                }
            ),
            now=T0 + 2,
            expected={"error": str(DenyReason.SCOPE_WIDEN_DENIED)},
        ),
        case(
            "delegation/depth",
            "delegation.verify",
            parent=parent,
            child=variant(delegation_depth=2),
            now=T0 + 2,
            expected={"error": str(DenyReason.DELEGATION_DEPTH_EXCEEDED)},
        ),
        case(
            "delegation/expiry",
            "delegation.verify",
            parent=parent,
            child=variant(exp=T0 + GRANT_TTL + 1),
            now=T0 + 2,
            expected={"error": str(DenyReason.DELEGATION_EXPIRY_EXCEEDED)},
        ),
        case(
            "delegation/wrong-parent",
            "delegation.verify",
            parent=parent,
            child=variant(parent="grant:other"),
            now=T0 + 2,
            expected={"error": str(DenyReason.DELEGATION_INVALID)},
        ),
        case(
            "delegation/budget",
            "delegation.verify",
            parent=parent,
            child=variant(budget={"tokens": 1500}),
            now=T0 + 2,
            expected={"error": str(DenyReason.DELEGATION_INVALID)},
        ),
        case(
            "delegation/not-delegable",
            "delegation.verify",
            parent=parent,
            child=variant(account="account:other-bot"),
            now=T0 + 2,
            expected={"error": str(DenyReason.DELEGATION_INVALID)},
        ),
        case(
            "delegation/parent-expired",
            "delegation.verify",
            parent=parent,
            child=valid_child,
            now=T0 + GRANT_TTL,
            expected={"error": str(DenyReason.GRANT_EXPIRED)},
        ),
    ]


def receipt_cases(credential: dict) -> list[dict]:
    base = {
        "type": models.RECEIPT_TYPE,
        "id": "receipt:01",
        "decision": "allow",
        "reason": "allowed",
        "credential_hash": models.credential_hash(credential),
        "account": "account:deploy-bot",
        "action": "github.issue.read",
        "resource": "repo:acme/widgets",
        "input_hash": "sha256:" + "55" * 32,
        "registry_id": "registry:acme",
        "registry_version": 1,
        "merkle_root": "sha256:" + "66" * 32,
        "at": T0 + 2,
        "gate": "gate:acme",
        "claims": {},
        "ext": {},
    }
    envelope = sign(base, models.RECEIPT_TYPE, "gate")
    tampered = _tamper(envelope, "decision", "deny")
    future = dict(base)
    future["at"] = T0 + 100
    future_envelope = sign(future, models.RECEIPT_TYPE, "gate")

    return [
        case(
            "receipt/valid",
            "receipt.verify",
            envelope=envelope,
            trust=["gate"],
            now=T0 + 3,
            expected={"ok": True},
        ),
        case(
            "receipt/tampered",
            "receipt.verify",
            envelope=tampered,
            trust=["gate"],
            now=T0 + 3,
            expected={"error": str(DenyReason.SIGNATURE_INVALID)},
        ),
        case(
            "receipt/wrong-key",
            "receipt.verify",
            envelope=envelope,
            trust=["issuer"],
            now=T0 + 3,
            expected={"error": str(DenyReason.UNTRUSTED_KEY)},
        ),
        case(
            "receipt/future",
            "receipt.verify",
            envelope=future_envelope,
            trust=["gate"],
            now=T0 + 3,
            expected={"error": str(DenyReason.RECEIPT_INVALID)},
        ),
        case(
            "receipt/stale",
            "receipt.verify",
            envelope=envelope,
            trust=["gate"],
            now=T0 + 40,
            max_age=30,
            expected={"error": str(DenyReason.RECEIPT_STALE)},
        ),
    ]


def object_state_cases() -> list[dict]:
    base = {
        "type": models.OBJECT_STATE_TYPE,
        "object": "github:acme/widgets",
        "state": "active",
        "attributes": {"archived": False},
        "source": "github",
        "issued_at": T0,
        "expires_at": T0 + 60,
    }
    envelope = sign(base, models.OBJECT_STATE_TYPE, "connect")
    expired = sign(base, models.OBJECT_STATE_TYPE, "connect")
    future = dict(base)
    future["issued_at"] = T0 + 100
    future["expires_at"] = T0 + 160
    future_envelope = sign(future, models.OBJECT_STATE_TYPE, "connect")

    return [
        case(
            "object-state/valid",
            "object_state.verify",
            envelope=envelope,
            trust=["connect"],
            now=T0 + 1,
            expected={"ok": True},
        ),
        case(
            "object-state/expired",
            "object_state.verify",
            envelope=expired,
            trust=["connect"],
            now=T0 + 61,
            expected={"error": str(DenyReason.OBJECT_STATE_STALE)},
        ),
        case(
            "object-state/future",
            "object_state.verify",
            envelope=future_envelope,
            trust=["connect"],
            now=T0 + 1,
            expected={"error": str(DenyReason.OBJECT_STATE_STALE)},
        ),
        case(
            "object-state/tampered",
            "object_state.verify",
            envelope=_tamper(envelope, "state", "suspended"),
            trust=["connect"],
            now=T0 + 1,
            expected={"error": str(DenyReason.SIGNATURE_INVALID)},
        ),
        case(
            "object-state/wrong-key",
            "object_state.verify",
            envelope=envelope,
            trust=["issuer"],
            now=T0 + 1,
            expected={"error": str(DenyReason.UNTRUSTED_KEY)},
        ),
    ]


def attestation_cases() -> list[dict]:
    base = {
        "type": models.ATTESTATION_TYPE,
        "definition_digest": "sha256:" + "ab" * 32,
        "environment_digest": "sha256:" + "cd" * 32,
        "instance": "instance:run-01",
        "launcher": "launcher:open-refinery",
        "measured_at": T0,
        "strength": "launcher",
    }
    launcher_envelope = sign(base, models.ATTESTATION_TYPE, "attest")
    self_payload = dict(base)
    self_payload["strength"] = "self"
    self_envelope = sign(self_payload, models.ATTESTATION_TYPE, "attest")
    future = dict(base)
    future["measured_at"] = T0 + 100
    future_envelope = sign(future, models.ATTESTATION_TYPE, "attest")

    return [
        case(
            "attestation/launcher-meets-launcher",
            "attestation.verify",
            envelope=launcher_envelope,
            trust=["attest"],
            minimum="launcher",
            now=T0 + 1,
            expected={"ok": True},
        ),
        case(
            "attestation/self-meets-self",
            "attestation.verify",
            envelope=self_envelope,
            trust=["attest"],
            minimum="self",
            now=T0 + 1,
            expected={"ok": True},
        ),
        case(
            "attestation/self-below-launcher",
            "attestation.verify",
            envelope=self_envelope,
            trust=["attest"],
            minimum="launcher",
            now=T0 + 1,
            expected={"error": str(DenyReason.ATTESTATION_TOO_WEAK)},
        ),
        case(
            "attestation/launcher-below-platform",
            "attestation.verify",
            envelope=launcher_envelope,
            trust=["attest"],
            minimum="platform",
            now=T0 + 1,
            expected={"error": str(DenyReason.ATTESTATION_TOO_WEAK)},
        ),
        case(
            "attestation/future",
            "attestation.verify",
            envelope=future_envelope,
            trust=["attest"],
            minimum="launcher",
            now=T0 + 1,
            expected={"error": str(DenyReason.ATTESTATION_INVALID)},
        ),
        case(
            "attestation/tampered",
            "attestation.verify",
            envelope=_tamper(launcher_envelope, "strength", "self"),
            trust=["attest"],
            minimum="launcher",
            now=T0 + 1,
            expected={"error": str(DenyReason.SIGNATURE_INVALID)},
        ),
    ]


def entity_cases() -> list[dict]:
    principal = {
        "kind": "principal",
        "id": "principal:ian@acme",
        "org": "acme",
        "status": "active",
        "version": 1,
        "ext": {},
    }
    return [
        case(
            "entity/parse-principal",
            "entity.parse",
            value=principal,
            expected={"kind": "principal", "id": "principal:ian@acme"},
        ),
        case(
            "entity/reject-unknown-kind",
            "entity.parse",
            value={"kind": "robot", "id": "robot:x"},
            expect_error="model_invalid",
        ),
        case(
            "entity/hash",
            "models.entity_hash",
            value=principal,
            expected=models.entity_hash(principal),
        ),
    ]


def main() -> None:
    FIXTURES.mkdir(parents=True, exist_ok=True)
    write_keys()
    write_document("canonical.json", canonical_cases())
    write_document("scope.json", scope_cases())
    write_document("merkle.json", merkle_cases())
    write_document("envelope.json", envelope_cases())

    credential = credential_payload()
    write_document("credential.json", credential_cases(credential))
    write_document("snapshot.json", snapshot_cases())
    write_document("proof.json", proof_cases(credential))
    write_document("delegation.json", delegation_cases())
    write_document("receipt.json", receipt_cases(credential))
    write_document("object-state.json", object_state_cases())
    write_document("attestation.json", attestation_cases())
    write_document("entity.json", entity_cases())

    if PACKAGE_FIXTURES.exists():
        shutil.rmtree(PACKAGE_FIXTURES)
    shutil.copytree(FIXTURES, PACKAGE_FIXTURES)
    print(f"synced {PACKAGE_FIXTURES.relative_to(ROOT)}")
    print("fixtures generated")


if __name__ == "__main__":
    main()
