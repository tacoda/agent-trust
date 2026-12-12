"""Local state for the Agent Trust CLI.

State is a directory with a SQLite registry, one ML-DSA key per product role,
and the agent's cached credential and allowlist. Key files are written with mode
0600. New state uses ML-DSA-65 by default; ML-DSA-87 is the high-assurance
option. No other signature algorithm is supported.
"""

from __future__ import annotations

import contextlib
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from agent_trust import keyfiles
from agent_trust.agent import AgentSidecar
from agent_trust.attest import AttestationAdapter
from agent_trust.authority import Authority, AuthorityConfig, LocalSigner
from agent_trust.connect import ConnectService, GitHubConnector, HttpConnector
from agent_trust.core import crypto
from agent_trust.core import scope as scope_mod
from agent_trust.evidence import EvidenceStore
from agent_trust.gate import Gate, GateConfig, GateStateStore
from agent_trust.registry import HttpsRegistryClient, Registry, RegistryClient, Store
from agent_trust.registry import tls as tls_mod

DEFAULT_STATE_DIR = ".agent-trust"
CONFIG_FILE = "config.json"
REGISTRY_KEY = "registry.key"
AUTHORITY_KEY = "authority.key"
AGENT_KEY = "agent.key"
GATE_KEY = "gate.key"
ATTEST_KEY = "attest.key"
CONNECT_KEY = "connect.key"
PUBLISHER_KEY = "publisher.key"
EVIDENCE_DB = "evidence.db"
AGENT_CREDENTIAL = "agent.credential.json"
AGENT_ALLOWLIST = "agent.allowlist.json"
REGISTRY_DB = "registry.db"

DEFAULT_CRYPTO_MODE = "ml-dsa-65"

CRYPTO_MODES = {
    "ml-dsa-65": "ML-DSA-65",
    "ml-dsa-87": "ML-DSA-87",
}


@dataclass(frozen=True)
class State:
    state_dir: Path
    registry_id: str
    issuer_id: str
    crypto_mode: str
    registry_key: crypto.KeyPair
    authority_key: crypto.KeyPair
    agent_key: crypto.KeyPair
    gate_key: crypto.KeyPair
    attest_key: crypto.KeyPair
    connect_key: crypto.KeyPair
    publisher_key: crypto.KeyPair
    gate_id: str


def normalize_crypto_mode(mode: str) -> str:
    if not isinstance(mode, str) or not mode:
        raise ValueError("crypto mode must be a non-empty string")
    if mode in CRYPTO_MODES:
        return CRYPTO_MODES[mode]
    if mode in {"ML-DSA-65", "ML-DSA-87"}:
        return mode
    raise ValueError(f"unknown crypto mode: {mode!r}")


def init_state(
    state_dir: str | Path = DEFAULT_STATE_DIR,
    *,
    registry_id: str = "registry:acme",
    issuer_id: str = "authority:acme",
    crypto_mode: str = DEFAULT_CRYPTO_MODE,
) -> State:
    """Create or load a local state directory."""

    path = Path(state_dir).expanduser().resolve()
    path.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        os.chmod(path, 0o700)

    config_path = path / CONFIG_FILE
    if config_path.exists():
        config = json.loads(config_path.read_text(encoding="utf-8"))
        registry_id = config.get("registry_id", registry_id)
        issuer_id = config.get("issuer_id", issuer_id)
        gate_id = config.get("gate_id", "gate:acme")
        mode = normalize_crypto_mode(config.get("crypto_mode") or _infer_mode(path / REGISTRY_KEY))
        if "gate_id" not in config or "crypto_mode" not in config:
            config["gate_id"] = gate_id
            config["crypto_mode"] = mode
            config_path.write_text(
                json.dumps(config, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            _chmod(config_path)
    else:
        gate_id = "gate:acme"
        mode = normalize_crypto_mode(crypto_mode)
        config = {
            "registry_id": registry_id,
            "issuer_id": issuer_id,
            "gate_id": gate_id,
            "crypto_mode": mode,
        }
        config_path.write_text(
            json.dumps(config, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        _chmod(config_path)

    mode = normalize_crypto_mode(mode)
    registry_key = _load_or_create_key(path / REGISTRY_KEY, mode)
    authority_key = _load_or_create_key(path / AUTHORITY_KEY, mode)
    agent_key = _load_or_create_key(path / AGENT_KEY, mode)
    gate_key = _load_or_create_key(path / GATE_KEY, mode)
    attest_key = _load_or_create_key(path / ATTEST_KEY, mode)
    connect_key = _load_or_create_key(path / CONNECT_KEY, mode)
    publisher_key = _load_or_create_key(path / PUBLISHER_KEY, mode)

    state = State(
        state_dir=path,
        registry_id=registry_id,
        issuer_id=issuer_id,
        crypto_mode=mode,
        registry_key=registry_key,
        authority_key=authority_key,
        agent_key=agent_key,
        gate_key=gate_key,
        attest_key=attest_key,
        connect_key=connect_key,
        publisher_key=publisher_key,
        gate_id=gate_id,
    )
    # Create the database and bind it to this registry id.
    open_registry(state).close()
    return state


def load_state(state_dir: str | Path = DEFAULT_STATE_DIR) -> State:
    path = Path(state_dir).expanduser().resolve()
    config_path = path / CONFIG_FILE
    if not config_path.exists():
        raise FileNotFoundError(f"no Agent Trust state at {path}; run 'agent-trust init' first")
    config = json.loads(config_path.read_text(encoding="utf-8"))
    mode = normalize_crypto_mode(config.get("crypto_mode") or _infer_mode(path / REGISTRY_KEY))
    return State(
        state_dir=path,
        registry_id=config["registry_id"],
        issuer_id=config["issuer_id"],
        crypto_mode=mode,
        registry_key=_load_key(path / REGISTRY_KEY),
        authority_key=_load_key(path / AUTHORITY_KEY),
        agent_key=_load_key(path / AGENT_KEY),
        gate_key=_load_or_create_key(path / GATE_KEY, mode),
        attest_key=_load_or_create_key(path / ATTEST_KEY, mode),
        connect_key=_load_or_create_key(path / CONNECT_KEY, mode),
        publisher_key=_load_or_create_key(path / PUBLISHER_KEY, mode),
        gate_id=config.get("gate_id", "gate:acme"),
    )


def open_registry(
    state: State,
    socket_path: str | None = None,
    *,
    registry_url: str | None = None,
    ca_file: str | None = None,
    cert_file: str | None = None,
    key_file: str | None = None,
) -> Registry | RegistryClient | HttpsRegistryClient:
    if socket_path is not None and registry_url is not None:
        raise ValueError("pass a Unix socket or a registry URL, not both")
    if registry_url is not None:
        if ca_file is None:
            raise ValueError("a registry URL needs --registry-ca for a pinned TLS root")
        context = tls_mod.client_context(
            ca_file=ca_file,
            certfile=cert_file,
            keyfile=key_file,
        )
        return HttpsRegistryClient(registry_url, ssl_context=context)
    if socket_path is not None:
        return RegistryClient(socket_path)
    store = Store(state.state_dir / REGISTRY_DB)
    return Registry(store, state.registry_key, registry_id=state.registry_id)


def open_authority(state: State, registry: Registry | RegistryClient) -> Authority:
    registry_trust_store = crypto.TrustStore.from_public_key(state.registry_key)
    attestation_store = crypto.TrustStore.from_public_key(state.attest_key)
    return Authority(
        LocalSigner(state.authority_key),
        registry,
        registry_trust_store,
        config=AuthorityConfig(
            issuer_id=state.issuer_id,
            min_attestation="launcher",
            require_attestation_evidence=True,
            require_publisher_signature=True,
        ),
        registry_id=state.registry_id,
        attestation_store=attestation_store,
        publisher_store=crypto.TrustStore.from_public_key(state.publisher_key),
    )


def open_evidence(state: State) -> EvidenceStore:
    return EvidenceStore(
        state.state_dir / EVIDENCE_DB,
        crypto.TrustStore.from_public_key(state.gate_key),
        expected_gate_id=state.gate_id,
    )


def open_gate(
    state: State,
    registry: Registry | RegistryClient,
    *,
    evidence: EvidenceStore | None = None,
    object_state: object | None = None,
) -> Gate:
    return Gate(
        registry,
        authority_store=crypto.TrustStore.from_public_key(state.authority_key),
        registry_store=crypto.TrustStore.from_public_key(state.registry_key),
        key=state.gate_key,
        config=GateConfig(
            gate_id=state.gate_id,
            issuer_id=state.issuer_id,
            registry_id=state.registry_id,
            min_attestation="launcher",
            require_signed_grant=True,
            require_attestation_evidence=True,
            require_publisher_signature=True,
        ),
        object_state=object_state,
        object_state_store=(
            crypto.TrustStore.from_public_key(state.connect_key)
            if object_state is not None
            else None
        ),
        attestation_store=crypto.TrustStore.from_public_key(state.attest_key),
        publisher_store=crypto.TrustStore.from_public_key(state.publisher_key),
        evidence=evidence if evidence is not None else open_evidence(state),
        state_store=GateStateStore(state.state_dir / "gate.state.db"),
    )


def open_attestation(
    state: State,
    *,
    strength: str = "launcher",
    launcher: str = "launcher:agent-trust-cli",
) -> AttestationAdapter:
    return AttestationAdapter(
        state.attest_key,
        strength=strength,
        launcher=launcher,
    )


def open_connect(
    state: State,
    *,
    github_token: str | None = None,
    url_template: str | None = None,
) -> ConnectService:
    return ConnectService(
        state.connect_key,
        {
            "github": GitHubConnector(token=github_token),
            "http": HttpConnector(url_template or "{id}"),
        },
    )


def open_agent(state: State) -> AgentSidecar:
    allowlist = load_allowlist(state)
    return AgentSidecar(state.agent_key, allowlist=allowlist, max_proof_ttl=30)


def issuer_trust_store(state: State, issuer_key: str | None = None) -> crypto.TrustStore:
    return crypto.TrustStore.from_public_key(
        issuer_key if issuer_key is not None else state.authority_key
    )


def save_credential(state: State, envelope: dict[str, Any]) -> Path:
    path = state.state_dir / AGENT_CREDENTIAL
    path.write_text(json.dumps(envelope, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    _chmod(path)
    return path


def load_credential(state: State) -> dict[str, Any]:
    path = state.state_dir / AGENT_CREDENTIAL
    if not path.exists():
        raise FileNotFoundError(f"no cached credential at {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def save_allowlist(state: State, scope: scope_mod.Scope) -> Path:
    path = state.state_dir / AGENT_ALLOWLIST
    path.write_text(
        json.dumps(scope.to_dict(), indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    _chmod(path)
    return path


def load_allowlist(state: State) -> scope_mod.Scope | None:
    path = state.state_dir / AGENT_ALLOWLIST
    if not path.exists():
        return None
    return scope_mod.Scope.from_dict(json.loads(path.read_text(encoding="utf-8")))


def save_key(path: Path, key: crypto.KeyPair) -> None:
    keyfiles.write_key_file(path, key, passphrase=_passphrase())


def _load_or_create_key(path: Path, mode: str) -> crypto.KeyPair:
    if not path.exists():
        key = crypto.generate_keypair(mode)
        save_key(path, key)
        return key
    return _load_key(path)


def _load_key(path: Path) -> crypto.KeyPair:
    if not path.exists():
        raise FileNotFoundError(f"missing key file {path}")
    return keyfiles.read_key_file(path, passphrase=_passphrase())


def _passphrase() -> str | None:
    value = os.environ.get("AGENT_TRUST_KEY_PASSPHRASE")
    file_value = os.environ.get("AGENT_TRUST_KEY_PASSPHRASE_FILE")
    if value and file_value:
        raise ValueError(
            "set AGENT_TRUST_KEY_PASSPHRASE or AGENT_TRUST_KEY_PASSPHRASE_FILE, not both"
        )
    if file_value:
        value = Path(file_value).read_text(encoding="utf-8").rstrip("\n")
    return value or None


def _infer_mode(path: Path) -> str:
    if not path.exists():
        return DEFAULT_CRYPTO_MODE
    text = path.read_text(encoding="utf-8").strip()
    if text.startswith("{"):
        payload = json.loads(text)
        if payload.get("format") == keyfiles.KEY_FILE_FORMAT:
            try:
                return keyfiles.read_key_file(path, passphrase=_passphrase()).alg
            except ValueError:
                return DEFAULT_CRYPTO_MODE
        return str(payload.get("mode", DEFAULT_CRYPTO_MODE))
    prefix = text.split(":", 1)[0]
    return {
        "ml-dsa-65-secret": "ML-DSA-65",
        "ml-dsa-87-secret": "ML-DSA-87",
    }.get(prefix, DEFAULT_CRYPTO_MODE)


def _chmod(path: Path) -> None:
    with contextlib.suppress(OSError):
        os.chmod(path, 0o600)
