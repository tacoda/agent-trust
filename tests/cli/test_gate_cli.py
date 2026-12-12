from __future__ import annotations

import json
import time
from pathlib import Path

from signet_cli import state as state_mod
from signet_cli.cli import EXIT_DENIED, main

T0 = 1_786_000_000


def run(capsys, args: list[str]) -> tuple[int, dict]:
    code = main(args)
    output = capsys.readouterr().out
    return code, json.loads(output)


def setup_flow(tmp_path: Path):
    state = state_mod.init_state(tmp_path)
    registry = state_mod.open_registry(state)
    try:
        authority = state_mod.open_authority(state, registry)
        agent = state_mod.open_agent(state)
        now = int(time.time())
        scope = {
            "capabilities": [{"action": "github.issue.read", "resource": "repo:acme/**"}],
            "constraints": {"tokens": 1000},
        }
        entities = [
            {
                "kind": "principal",
                "id": "principal:ian@acme",
                "org": "acme",
                "status": "active",
                "version": 0,
                "ext": {},
            },
            {
                "kind": "account",
                "id": "account:deploy-bot",
                "principal_id": "principal:ian@acme",
                "handle": "deploy-bot@open-refinery.agent",
                "scope_ceiling": scope,
                "status": "active",
                "version": 0,
                "ext": {},
            },
            {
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
            {
                "kind": "instance",
                "id": "instance:run-01",
                "definition_id": "definition:deploy-bot@1",
                "key": agent.public_key,
                "launched_at": now,
                "expires_at": now + 86400,
                "attestation": "launcher",
                "status": "active",
                "version": 0,
                "ext": {},
            },
        ]
        for entity in entities:
            registry.register(entity, actor="operator:test", now=now)
        grant = authority.issue_grant(
            "account:deploy-bot",
            scope,
            now=now,
            budget={"tokens": 1000},
            delegation_depth=2,
        )
        credential = authority.issue_credential(
            account_id="account:deploy-bot",
            definition_id="definition:deploy-bot@1",
            instance_id="instance:run-01",
            grant_id=grant["payload"]["id"],
            key=agent.public_key,
            now=now,
        )
        agent.load_credential(credential, authority.trust_store, now=now)
        request = {
            "action": "github.issue.read",
            "resource": "repo:acme/widgets",
            "input_hash": "sha256:" + "55" * 32,
        }
        proof = agent.proof(
            request["action"],
            request["resource"],
            request["input_hash"],
            now=now,
        )
        credential_path = tmp_path / "credential.json"
        proof_path = tmp_path / "proof.json"
        grant_path = tmp_path / "grant.json"
        credential_path.write_text(json.dumps(credential), encoding="utf-8")
        proof_path.write_text(json.dumps(proof), encoding="utf-8")
        grant_path.write_text(json.dumps(grant), encoding="utf-8")
        return state, request, now
    finally:
        registry.close()


def test_init_creates_gate_key(tmp_path, capsys):
    code, document = run(capsys, ["--state-dir", str(tmp_path), "init"])
    assert code == 0
    assert document["gate_id"] == "gate:acme"
    assert "gate" in document["keys"]
    assert (tmp_path / "gate.key").exists()


def test_gate_check_verify_and_evidence(tmp_path, capsys):
    _state, request, now = setup_flow(tmp_path)
    credential_path = tmp_path / "credential.json"
    proof_path = tmp_path / "proof.json"
    grant_path = tmp_path / "grant.json"

    code, document = run(
        capsys,
        [
            "--state-dir",
            str(tmp_path),
            "--now",
            str(now + 1),
            "gate",
            "check",
            "--credential-file",
            str(credential_path),
            "--proof-file",
            str(proof_path),
            "--grant-file",
            str(grant_path),
            "--action",
            request["action"],
            "--resource",
            request["resource"],
            "--input-hash",
            request["input_hash"],
        ],
    )
    assert code == 0
    assert document["ok"] is True
    assert document["decision"]["allowed"] is True
    receipt = document["decision"]["receipt"]
    assert receipt is not None
    receipt_path = tmp_path / "receipt.json"
    receipt_path.write_text(json.dumps(receipt), encoding="utf-8")

    code, document = run(
        capsys,
        [
            "--state-dir",
            str(tmp_path),
            "--now",
            str(now + 2),
            "verify",
            "receipt",
            "--file",
            str(receipt_path),
        ],
    )
    assert code == 0
    assert document["receipt"]["decision"] == "allow"

    code, document = run(
        capsys,
        [
            "--state-dir",
            str(tmp_path),
            "evidence",
            "verify",
        ],
    )
    assert code == 0
    assert document["ok"] is True
    assert document["count"] == 1

    bundle_path = tmp_path / "bundle.json"
    code, document = run(
        capsys,
        [
            "--state-dir",
            str(tmp_path),
            "evidence",
            "export",
            "--output",
            str(bundle_path),
        ],
    )
    assert code == 0
    assert bundle_path.exists()
    assert document["output"] == str(bundle_path)


def test_verify_receipt_with_pinned_key_without_state(tmp_path, capsys):
    state, request, now = setup_flow(tmp_path)
    code, document = run(
        capsys,
        [
            "--state-dir",
            str(tmp_path),
            "--now",
            str(now + 1),
            "gate",
            "check",
            "--credential-file",
            str(tmp_path / "credential.json"),
            "--proof-file",
            str(tmp_path / "proof.json"),
            "--grant-file",
            str(tmp_path / "grant.json"),
            "--action",
            request["action"],
            "--resource",
            request["resource"],
            "--input-hash",
            request["input_hash"],
        ],
    )
    assert code == 0
    receipt = document["decision"]["receipt"]
    receipt_path = tmp_path / "receipt.json"
    receipt_path.write_text(json.dumps(receipt), encoding="utf-8")
    gate_key = state.gate_key.public_text

    code, document = run(
        capsys,
        [
            "--state-dir",
            str(tmp_path / "missing"),
            "--now",
            str(now + 2),
            "verify",
            "receipt",
            "--file",
            str(receipt_path),
            "--gate-key",
            gate_key,
        ],
    )
    assert code == 0
    assert document["ok"] is True


def test_gate_deny_and_tampered_receipt(tmp_path, capsys):
    state, request, now = setup_flow(tmp_path)
    grant = json.loads((tmp_path / "grant.json").read_text(encoding="utf-8"))
    registry = state_mod.open_registry(state)
    try:
        registry.revoke(grant["payload"]["id"], actor="operator:test", now=now + 2)
    finally:
        registry.close()

    code, document = run(
        capsys,
        [
            "--state-dir",
            str(tmp_path),
            "--now",
            str(now + 3),
            "gate",
            "check",
            "--credential-file",
            str(tmp_path / "credential.json"),
            "--proof-file",
            str(tmp_path / "proof.json"),
            "--grant-file",
            str(tmp_path / "grant.json"),
            "--action",
            request["action"],
            "--resource",
            request["resource"],
            "--input-hash",
            request["input_hash"],
        ],
    )
    assert code == EXIT_DENIED
    assert document["decision"]["allowed"] is False
    assert document["decision"]["reason"] == "entity_not_active"

    tampered = dict(document["decision"]["receipt"])
    tampered["payload"] = dict(tampered["payload"])
    tampered["payload"]["reason"] = "tampered"
    receipt_path = tmp_path / "tampered.json"
    receipt_path.write_text(json.dumps(tampered), encoding="utf-8")
    code, document = run(
        capsys,
        [
            "--state-dir",
            str(tmp_path),
            "verify",
            "receipt",
            "--file",
            str(receipt_path),
        ],
    )
    assert code == 5
    assert document["error"]["code"] == "signature_invalid"
