from __future__ import annotations

import json
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from agent_trust import crypto, verify
from agent_trust.attest import verify_evidence
from agent_trust.cli import state as state_mod
from agent_trust.cli.cli import EXIT_DENIED, main
from agent_trust.core import publisher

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
                **publisher.fields(
                    "definition:deploy-bot@1",
                    "sha256:" + "ab" * 32,
                    state.publisher_key,
                ),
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
        attest = state_mod.open_attestation(state, strength="launcher", launcher="launcher:test")
        attestation = attest.measure("sha256:" + "ab" * 32, "instance:run-01", now=now)
        credential = authority.issue_credential(
            account_id="account:deploy-bot",
            definition_id="definition:deploy-bot@1",
            instance_id="instance:run-01",
            grant_id=grant["payload"]["id"],
            key=agent.public_key,
            now=now,
            attestation_evidence=attestation,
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
        attestation_path = tmp_path / "attestation.json"
        credential_path.write_text(json.dumps(credential), encoding="utf-8")
        proof_path.write_text(json.dumps(proof), encoding="utf-8")
        grant_path.write_text(json.dumps(grant), encoding="utf-8")
        attestation_path.write_text(json.dumps(attestation), encoding="utf-8")
        return state, request, now
    finally:
        registry.close()


def test_init_creates_gate_key(tmp_path, capsys):
    code, document = run(capsys, ["--state-dir", str(tmp_path), "init"])
    assert code == 0
    assert document["gate_id"] == "gate:acme"
    assert {"gate", "attest", "connect", "publisher"} <= set(document["keys"])
    assert (tmp_path / "gate.key").exists()
    assert (tmp_path / "attest.key").exists()
    assert (tmp_path / "publisher.key").exists()
    assert (tmp_path / "connect.key").exists()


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
            "--attestation-file",
            str(tmp_path / "attestation.json"),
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

    checkpoint_path = tmp_path / "checkpoint.json"
    anchor_path = tmp_path / "checkpoints.jsonl"
    code, document = run(
        capsys,
        [
            "--state-dir",
            str(tmp_path),
            "--now",
            str(now + 2),
            "evidence",
            "checkpoint",
            "--anchor-file",
            str(anchor_path),
        ],
    )
    assert code == 0
    checkpoint_path.write_text(json.dumps(document["checkpoint"]), encoding="utf-8")

    code, document = run(
        capsys,
        [
            "--state-dir",
            str(tmp_path),
            "--now",
            str(now + 3),
            "evidence",
            "verify",
            "--anchor-file",
            str(anchor_path),
        ],
    )
    assert code == 0
    assert document["ok"] is True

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
    bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    assert "signed_checkpoint" in bundle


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
            "--attestation-file",
            str(tmp_path / "attestation.json"),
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
            "--attestation-file",
            str(tmp_path / "attestation.json"),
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


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def do_GET(self):
        if self.path == "/active":
            self._json(200, {"state": "active"})
        else:
            self._json(404, {"state": "unknown"})

    def _json(self, status, payload):
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


@contextmanager
def http_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_attest_measure(tmp_path, capsys):
    state = state_mod.init_state(tmp_path)
    code, document = run(
        capsys,
        [
            "--state-dir",
            str(tmp_path),
            "--now",
            str(T0),
            "attest",
            "measure",
            "--definition-digest",
            "sha256:" + "ab" * 32,
            "--instance",
            "instance:run-01",
            "--strength",
            "launcher",
            "--launcher",
            "launcher:test",
        ],
    )
    assert code == 0
    evidence = document["attestation"]
    payload = verify_evidence(
        evidence,
        crypto.TrustStore.from_public_key(state.attest_key),
        minimum="launcher",
        now=T0 + 1,
    )
    assert payload.definition_digest == "sha256:" + "ab" * 32
    assert payload.instance == "instance:run-01"
    assert payload.launcher == "launcher:test"


def test_connect_check_http(tmp_path, capsys):
    state = state_mod.init_state(tmp_path)
    with http_server() as base:
        code, document = run(
            capsys,
            [
                "--state-dir",
                str(tmp_path),
                "--now",
                str(T0),
                "connect",
                "check",
                "--object",
                "http:active",
                "--url-template",
                f"{base}/{{id}}",
            ],
        )
    assert code == 0
    statement = document["statement"]
    payload = verify.object_state(
        statement,
        crypto.TrustStore.from_public_key(state.connect_key),
        now=T0 + 1,
    )
    assert payload.state == "active"
    assert payload.object == "http:active"


def test_gate_check_with_attestation_file(tmp_path, capsys):
    _state, request, now = setup_flow(tmp_path)
    code, document = run(
        capsys,
        [
            "--state-dir",
            str(tmp_path),
            "--now",
            str(now),
            "attest",
            "measure",
            "--definition-digest",
            "sha256:" + "ab" * 32,
            "--instance",
            "instance:run-01",
            "--strength",
            "launcher",
            "--launcher",
            "launcher:test",
        ],
    )
    assert code == 0
    attestation_path = tmp_path / "attestation.json"
    attestation_path.write_text(json.dumps(document["attestation"]), encoding="utf-8")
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
            "--attestation-file",
            str(attestation_path),
            "--action",
            request["action"],
            "--resource",
            request["resource"],
            "--input-hash",
            request["input_hash"],
        ],
    )
    assert code == 0
    assert document["decision"]["allowed"] is True


def test_init_encrypts_keys_with_passphrase(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENT_TRUST_KEY_PASSPHRASE", "correct horse battery staple")
    state = state_mod.init_state(tmp_path)
    assert (tmp_path / "gate.key").read_text(encoding="utf-8").lstrip().startswith("{")
    assert (tmp_path / "publisher.key").read_text(encoding="utf-8").lstrip().startswith("{")
    loaded = state_mod.load_state(tmp_path)
    assert loaded.gate_key.kid == state.gate_key.kid

    monkeypatch.delenv("AGENT_TRUST_KEY_PASSPHRASE")
    with pytest.raises(ValueError):
        state_mod.load_state(tmp_path)
