from __future__ import annotations

import shutil
import socket
import socketserver
import tempfile
from pathlib import Path

import pytest

from agent_trust import verify
from agent_trust.authority import Authority, AuthorityConfig, LocalEd25519Signer
from agent_trust.registry import RegistryClient, RegistryClientError, serve

T0 = 1_786_000_000

pytestmark = pytest.mark.skipif(
    not hasattr(socketserver, "ThreadingUnixStreamServer") or not hasattr(socket, "AF_UNIX"),
    reason="Unix sockets are not available",
)


@pytest.fixture
def socket_path():
    base = "/tmp" if Path("/tmp").is_dir() else None
    directory = Path(tempfile.mkdtemp(prefix="agent_trust-", dir=base))
    try:
        yield directory / "r.sock"
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def test_server_health_and_snapshot(registry, directory, socket_path):
    with serve(registry, socket_path, clock=lambda: T0):
        client = RegistryClient(socket_path)
        assert client.health()["ok"] is True
        assert client.ready()["ok"] is True
        assert client.well_known()["product"] == "agent-trust-registry"
        envelope = client.snapshot(now=T0 + 1)
        snapshot = verify.snapshot(envelope, registry.trust_store, now=T0 + 1)
        assert snapshot.version == 5
        assert snapshot.entity_count == 5


def test_server_register_and_read(registry, directory, socket_path):
    with serve(registry, socket_path, clock=lambda: T0):
        client = RegistryClient(socket_path)
        entity = client.register(
            {
                "kind": "principal",
                "id": "principal:http",
                "org": "acme",
                "status": "active",
                "version": 0,
                "ext": {},
            },
            actor="operator:http",
            now=T0,
        )
        assert entity["version"] == 1
        assert client.get("principal:http")["id"] == "principal:http"
        assert len(client.list()) == 6
        assert len(client.list("principal")) == 2
        assert len(client.events(since=5)) == 1


def test_server_rejects_agent_actor(registry, directory, socket_path):
    with serve(registry, socket_path, clock=lambda: T0):
        client = RegistryClient(socket_path)
        with pytest.raises(RegistryClientError) as excinfo:
            client.register(
                {
                    "kind": "principal",
                    "id": "principal:http",
                    "org": "acme",
                    "status": "active",
                    "version": 0,
                    "ext": {},
                },
                actor="account:bot",
                now=T0,
            )
        assert str(excinfo.value.reason) == "actor_not_allowed"


def test_authority_over_unix_socket(registry, keys, directory, socket_path):
    with serve(registry, socket_path, clock=lambda: T0):
        client = RegistryClient(socket_path)
        authority = Authority(
            LocalEd25519Signer(keys.issuer),
            client,
            registry.trust_store,
            config=AuthorityConfig(issuer_id="authority:acme"),
            registry_id="registry:acme",
        )
        grant = authority.issue_grant(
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
        grant_id = grant["payload"]["id"]
        assert registry.get(grant_id)["status"] == "active"
        credential = authority.issue_credential(
            account_id="account:deploy-bot",
            definition_id="definition:deploy-bot@1",
            instance_id="instance:run-01",
            grant_id=grant_id,
            key=keys.instance.public_text,
            now=T0,
        )
        verified = verify.credential(credential, authority.trust_store, now=T0 + 1)
        assert verified.grant == grant_id
        assert verified.key == keys.instance.public_text
