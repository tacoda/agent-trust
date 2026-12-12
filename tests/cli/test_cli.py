from __future__ import annotations

import json
import shutil
import tempfile
import time
from pathlib import Path

from agent_trust import verify
from agent_trust.cli import state as state_mod
from agent_trust.cli.cli import EXIT_DENIED, EXIT_UNAVAILABLE, main
from agent_trust.registry import serve


def run(capsys, args: list[str]) -> tuple[int, dict]:
    code = main(args)
    output = capsys.readouterr().out
    return code, json.loads(output)


def test_init_and_full_flow(tmp_path, capsys):
    state = str(tmp_path)
    code, document = run(capsys, ["--state-dir", state, "init"])
    assert code == 0
    assert document["ok"] is True
    assert (tmp_path / "registry.db").exists()
    assert (tmp_path / "registry.key").exists()
    assert (tmp_path / "authority.key").exists()
    assert (tmp_path / "agent.key").exists()

    code, _ = run(
        capsys,
        [
            "--state-dir",
            state,
            "registry",
            "register-principal",
            "--id",
            "principal:ian@acme",
            "--org",
            "acme",
        ],
    )
    assert code == 0
    scope = {
        "capabilities": [{"action": "github.issue.read", "resource": "repo:acme/**"}],
        "constraints": {"tokens": 1000},
    }
    code, _ = run(
        capsys,
        [
            "--state-dir",
            state,
            "registry",
            "register-account",
            "--id",
            "account:deploy-bot",
            "--principal",
            "principal:ian@acme",
            "--handle",
            "deploy-bot@open-refinery.agent",
            "--scope",
            json.dumps(scope),
        ],
    )
    assert code == 0
    code, _ = run(
        capsys,
        [
            "--state-dir",
            state,
            "registry",
            "publish-definition",
            "--id",
            "definition:deploy-bot@1",
            "--account",
            "account:deploy-bot",
            "--name",
            "deploy-bot",
            "--harness",
            "open-refinery",
            "--digest",
            "sha256:" + "ab" * 32,
        ],
    )
    assert code == 0
    code, _ = run(
        capsys,
        [
            "--state-dir",
            state,
            "registry",
            "register-instance",
            "--id",
            "instance:run-01",
            "--definition",
            "definition:deploy-bot@1",
            "--agent-key",
            "--attestation",
            "launcher",
        ],
    )
    assert code == 0

    code, document = run(
        capsys,
        [
            "--state-dir",
            state,
            "authority",
            "issue-grant",
            "--account",
            "account:deploy-bot",
            "--scope",
            json.dumps(scope),
            "--budget",
            json.dumps({"tokens": 1000}),
            "--depth",
            "2",
            "--delegable-to",
            "account:child-bot",
        ],
    )
    assert code == 0
    grant = document["grant"]
    grant_id = grant["payload"]["id"]

    code, document = run(
        capsys,
        [
            "--state-dir",
            state,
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
            state,
            "authority",
            "issue-credential",
            "--account",
            "account:deploy-bot",
            "--definition",
            "definition:deploy-bot@1",
            "--instance",
            "instance:run-01",
            "--grant",
            grant_id,
            "--agent-key",
            "--attestation-file",
            str(attestation_path),
        ],
    )
    assert code == 0
    credential = document["credential"]
    credential_path = tmp_path / "credential.json"
    credential_path.write_text(json.dumps(credential), encoding="utf-8")

    code, document = run(
        capsys,
        [
            "--state-dir",
            state,
            "agent",
            "load-credential",
            "--file",
            str(credential_path),
        ],
    )
    assert code == 0
    assert document["status"]["instance"] == "instance:run-01"

    input_hash = "sha256:" + "55" * 32
    code, document = run(
        capsys,
        [
            "--state-dir",
            state,
            "agent",
            "proof",
            "--action",
            "github.issue.read",
            "--resource",
            "repo:acme/widgets",
            "--input-hash",
            input_hash,
        ],
    )
    assert code == 0
    proof = document["proof"]

    state_dir = Path(state)
    config = json.loads((state_dir / "config.json").read_text())
    from agent_trust import crypto

    authority_public = crypto.keypair_from_private_text(
        (state_dir / "authority.key").read_text().strip()
    ).public_text
    verified = verify.proof(
        proof,
        credential=credential["payload"],
        request={
            "action": "github.issue.read",
            "resource": "repo:acme/widgets",
            "input_hash": input_hash,
        },
        now=proof["payload"]["iat"] + 1,
    )
    assert verified.action == "github.issue.read"
    assert config["registry_id"] == "registry:acme"
    assert authority_public.split(":", 1)[0] in {
        "ed25519",
        "rsa",
        "ml-dsa-65",
        "ml-dsa-87",
    }


def test_demo(capsys):
    code, document = run(capsys, ["demo"])
    assert code == 0
    assert document["ok"] is True
    assert all(document["checks"].values())


def test_denied_exit_code(tmp_path, capsys):
    state = str(tmp_path)
    run(capsys, ["--state-dir", state, "init"])
    code, document = run(
        capsys,
        [
            "--state-dir",
            state,
            "--actor",
            "account:bot",
            "registry",
            "register-principal",
            "--id",
            "principal:bot",
            "--org",
            "acme",
        ],
    )
    assert code == EXIT_DENIED
    assert document["error"]["code"] == "actor_not_allowed"


def test_missing_state(tmp_path, capsys):
    code, document = run(
        capsys,
        ["--state-dir", str(tmp_path / "missing"), "registry", "list"],
    )
    assert code == EXIT_UNAVAILABLE
    assert document["error"]["code"] == "unavailable"


def test_rotate(tmp_path, capsys):
    state = str(tmp_path)
    run(capsys, ["--state-dir", state, "init"])
    old_key = (tmp_path / "agent.key").read_text()
    code, document = run(capsys, ["--state-dir", state, "agent", "rotate"])
    assert code == 0
    new_key = (tmp_path / "agent.key").read_text()
    assert new_key != old_key
    assert document["new_public_key"].split(":", 1)[0] in {
        "ed25519",
        "rsa",
        "ml-dsa-65",
        "ml-dsa-87",
    }
    assert not (tmp_path / "agent.credential.json").exists()


def test_status_without_credential(tmp_path, capsys):
    state = str(tmp_path)
    run(capsys, ["--state-dir", state, "init"])
    code, document = run(capsys, ["--state-dir", state, "agent", "status"])
    assert code == 0
    assert document["status"]["instance"] is None
    assert document["status"]["proofs"] == 0
    assert "private" not in json.dumps(document)


def test_socket_backend(tmp_path, capsys):
    state = str(tmp_path)
    run(capsys, ["--state-dir", state, "init"])
    base = Path(tempfile.mkdtemp(prefix="agent-trust-cli-", dir="/tmp"))
    socket_path = base / "r.sock"
    state_object = state_mod.load_state(state)
    registry = state_mod.open_registry(state_object)
    try:
        with serve(registry, socket_path, clock=lambda: int(time.time())):
            code, document = run(
                capsys,
                [
                    "--state-dir",
                    state,
                    "--socket",
                    str(socket_path),
                    "registry",
                    "register-principal",
                    "--id",
                    "principal:socket",
                    "--org",
                    "acme",
                ],
            )
            assert code == 0
            assert document["entity"]["id"] == "principal:socket"
            code, document = run(
                capsys,
                [
                    "--state-dir",
                    state,
                    "--socket",
                    str(socket_path),
                    "registry",
                    "snapshot",
                ],
            )
            assert code == 0
            assert document["snapshot"]["payload"]["entity_count"] == 1
    finally:
        registry.close()
        shutil.rmtree(base, ignore_errors=True)


def test_demo_ml_dsa_87(capsys):
    code, document = run(capsys, ["demo", "--crypto-mode", "ml-dsa-87"])
    assert code == 0
    assert document["ok"] is True
    assert document["crypto_mode"] == "ML-DSA-87"
    assert all(document["checks"].values())


def test_init_ml_dsa_87(tmp_path, capsys):
    code, document = run(
        capsys,
        ["--state-dir", str(tmp_path), "init", "--crypto-mode", "ml-dsa-87"],
    )
    assert code == 0
    assert document["crypto_mode"] == "ML-DSA-87"
    for kid in document["keys"].values():
        assert kid.startswith("ml-dsa-87:")
    assert "ml-dsa-87-secret:" in (tmp_path / "registry.key").read_text()
