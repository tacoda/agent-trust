"""Command-line surface for the local Agent Trust loop."""

from __future__ import annotations

import argparse
import copy
import dataclasses
import json
import os
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from agent_trust.attest import AttestationAdapter, DefinitionManifest, verify_evidence
from agent_trust.cli import state as state_mod
from agent_trust.cli.state import State
from agent_trust.connect import ConnectorUnavailable, ConnectService, StaticConnector
from agent_trust.core import crypto, models, publisher, verify
from agent_trust.core import scope as scope_mod
from agent_trust.core.errors import AgentTrustError
from agent_trust.gate import Gate, GateConfig
from agent_trust.registry import Registry, serve_forever, serve_tls_forever
from agent_trust.registry import tls as registry_tls

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2
EXIT_DENIED = 3
EXIT_UNAVAILABLE = 4
EXIT_VERIFICATION = 5

VERIFICATION_CODES = {
    "signature_invalid",
    "untrusted_key",
    "payload_type_mismatch",
    "algorithm_not_allowed",
    "unsupported_critical_extension",
    "envelope_invalid",
    "canonical_json_invalid",
    "registry_signature_invalid",
    "merkle_root_mismatch",
    "merkle_proof_invalid",
    "entity_hash_mismatch",
}
DENIED_CODES = {
    "scope_denied",
    "scope_widen_denied",
    "entity_not_active",
    "entity_not_found",
    "definition_not_published",
    "definition_digest_mismatch",
    "credential_expired",
    "credential_not_yet_valid",
    "credential_missing",
    "credential_key_mismatch",
    "proof_expired",
    "proof_not_yet_valid",
    "proof_binding_mismatch",
    "proof_key_mismatch",
    "proof_replay",
    "delegation_invalid",
    "delegation_depth_exceeded",
    "delegation_expiry_exceeded",
    "attestation_too_weak",
    "attestation_invalid",
    "invalid_transition",
    "actor_not_allowed",
    "version_conflict",
    "conflict",
    "idempotency_conflict",
    "snapshot_too_old",
    "registry_rollback",
    "registry_equivocation",
    "registry_mismatch",
    "snapshot_stale",
    "snapshot_not_yet_valid",
    "ttl_exceeded",
    "invalid_request",
}
UNAVAILABLE_CODES = {"signer_unavailable", "registry_unavailable"}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-trust",
        description="Agent Trust operator CLI for the local registry, authority, and agent.",
    )
    parser.add_argument(
        "--state-dir",
        default=state_mod.DEFAULT_STATE_DIR,
        help="local state directory (default: .agent-trust)",
    )
    parser.add_argument("--json", action="store_true", help="compact JSON output")
    parser.add_argument("--now", type=int, default=None, help="override the clock (epoch seconds)")
    parser.add_argument("--actor", default="operator:cli", help="registry writer actor")
    parser.add_argument(
        "--socket",
        default=None,
        help="use a registry Unix socket instead of local SQLite",
    )
    parser.add_argument(
        "--registry-url",
        default=None,
        help="use an HTTPS registry endpoint instead of local SQLite",
    )
    parser.add_argument("--registry-ca", default=None, help="pinned TLS CA file")
    parser.add_argument("--registry-cert", default=None, help="client TLS certificate")
    parser.add_argument("--registry-key", default=None, help="client TLS private key")
    parser.add_argument("--version", action="version", version="agent-trust 0.1.0")
    sub = parser.add_subparsers(dest="command", required=True)

    def json_flag(target: argparse.ArgumentParser) -> None:
        target.add_argument("--json", action="store_true", default=argparse.SUPPRESS)

    init = sub.add_parser("init", help="create a local state directory")
    json_flag(init)
    init.add_argument("--registry-id", default="registry:acme")
    init.add_argument("--issuer-id", default="authority:acme")
    init.add_argument(
        "--crypto-mode",
        default=state_mod.DEFAULT_CRYPTO_MODE,
        choices=sorted(state_mod.CRYPTO_MODES),
        help="key algorithm or hybrid mode",
    )

    demo = sub.add_parser("demo", help="run the local end-to-end demo")
    json_flag(demo)
    demo.add_argument(
        "--crypto-mode",
        default=state_mod.DEFAULT_CRYPTO_MODE,
        choices=sorted(state_mod.CRYPTO_MODES),
        help="key algorithm or hybrid mode",
    )

    registry = sub.add_parser("registry", help="registry operations")
    json_flag(registry)
    registry_sub = registry.add_subparsers(dest="registry_command", required=True)

    def reg_parser(name: str, **kwargs: Any) -> argparse.ArgumentParser:
        target = registry_sub.add_parser(name, **kwargs)
        json_flag(target)
        return target

    principal = reg_parser("register-principal", help="register a principal")
    principal.add_argument("--id", required=True)
    principal.add_argument("--org", required=True)
    principal.add_argument("--status", default="active")

    account = reg_parser("register-account", help="register an account")
    account.add_argument("--id", required=True)
    account.add_argument("--principal", required=True)
    account.add_argument("--handle", required=True)
    account.add_argument("--scope", required=True, help="scope JSON")
    account.add_argument("--status", default="active")

    definition = reg_parser("publish-definition", help="register a definition revision")
    definition.add_argument("--id", required=True)
    definition.add_argument("--account", required=True)
    definition.add_argument("--name", required=True)
    definition.add_argument("--harness", required=True)
    definition.add_argument("--revision", type=int, default=1)
    definition.add_argument("--digest", required=True)
    definition.add_argument("--status", default="published")

    instance = reg_parser("register-instance", help="register an instance")
    instance.add_argument("--id", required=True)
    instance.add_argument("--definition", required=True)
    instance.add_argument("--key", default=None)
    instance.add_argument("--agent-key", action="store_true")
    instance.add_argument("--expires-at", type=int, default=None)
    instance.add_argument("--attestation", default="self")
    instance.add_argument("--status", default="active")

    show = reg_parser("show", help="read one entity")
    show.add_argument("--id", required=True)

    list_cmd = reg_parser("list", help="list entities")
    list_cmd.add_argument("--kind", default=None)

    snapshot = reg_parser("snapshot", help="sign a snapshot")
    snapshot.add_argument("--ids", default=None, help="comma-separated entity ids")
    snapshot.add_argument("--min-version", type=int, default=None)

    events = reg_parser("events", help="list events")
    events.add_argument("--since", type=int, default=0)

    serve = reg_parser("serve", help="serve the registry over a Unix socket or TLS")
    serve.add_argument("--socket", dest="server_socket", default=None)
    serve.add_argument("--host", default=None)
    serve.add_argument("--port", type=int, default=8443)
    serve.add_argument("--tls-cert", default=None)
    serve.add_argument("--tls-key", default=None)
    serve.add_argument("--tls-ca", default=None)
    serve.add_argument("--tls-require-client-cert", action="store_true")

    for name in ("suspend", "revoke", "retire", "deprecate"):
        action = reg_parser(name, help=f"{name} an entity")
        action.add_argument("--id", required=True)

    transfer = reg_parser("transfer", help="transfer an account")
    transfer.add_argument("--account", required=True)
    transfer.add_argument("--principal", required=True)

    narrow = reg_parser("narrow", help="narrow a grant scope")
    narrow.add_argument("--grant", required=True)
    narrow.add_argument("--scope", required=True, help="scope JSON")

    authority = sub.add_parser("authority", help="issuance")
    json_flag(authority)
    authority_sub = authority.add_subparsers(dest="authority_command", required=True)

    def auth_parser(name: str, **kwargs: Any) -> argparse.ArgumentParser:
        target = authority_sub.add_parser(name, **kwargs)
        json_flag(target)
        return target

    grant = auth_parser("issue-grant", help="issue a signed grant")
    grant.add_argument("--account", required=True)
    grant.add_argument("--scope", required=True, help="scope JSON")
    grant.add_argument("--budget", default=None, help="budget JSON")
    grant.add_argument("--depth", type=int, default=1)
    grant.add_argument("--parent", default=None)
    grant.add_argument("--delegable-to", default=None, help="comma-separated account ids")
    grant.add_argument("--ttl", type=int, default=None)

    credential = auth_parser("issue-credential", help="issue a signed credential")
    credential.add_argument("--account", required=True)
    credential.add_argument("--definition", required=True)
    credential.add_argument("--instance", required=True)
    credential.add_argument("--grant", required=True)
    credential.add_argument("--key", default=None)
    credential.add_argument("--agent-key", action="store_true")
    credential.add_argument("--attestation", default=None)
    credential.add_argument("--attestation-file", default=None)
    credential.add_argument("--ttl", type=int, default=None)

    agent = sub.add_parser("agent", help="sidecar operations")
    json_flag(agent)
    agent_sub = agent.add_subparsers(dest="agent_command", required=True)

    def agent_parser(name: str, **kwargs: Any) -> argparse.ArgumentParser:
        target = agent_sub.add_parser(name, **kwargs)
        json_flag(target)
        return target

    load = agent_parser("load-credential", help="verify and cache a credential")
    load.add_argument("--file", default="-")
    load.add_argument("--issuer-key", default=None)

    proof = agent_parser("proof", help="sign a proof of possession")
    proof.add_argument("--action", required=True)
    proof.add_argument("--resource", required=True)
    proof.add_argument("--input-hash", required=True)
    proof.add_argument("--ttl", type=int, default=30)

    agent_parser("status", help="show sidecar status")
    agent_parser("rotate", help="generate a new agent key")

    allowlist = agent_parser("allowlist", help="save a local allowlist")
    allowlist.add_argument("--scope", required=True, help="scope JSON")

    attest = sub.add_parser("attest", help="measure a definition")
    json_flag(attest)
    attest_sub = attest.add_subparsers(dest="attest_command", required=True)

    def attest_parser(name: str, **kwargs: Any) -> argparse.ArgumentParser:
        target = attest_sub.add_parser(name, **kwargs)
        json_flag(target)
        return target

    measure = attest_parser("measure", help="sign launch evidence")
    measure.add_argument("--manifest-file", default=None)
    measure.add_argument("--definition-digest", default=None)
    measure.add_argument("--instance", required=True)
    measure.add_argument(
        "--strength",
        default="launcher",
        choices=["self", "launcher", "platform", "hardware"],
    )
    measure.add_argument("--launcher", default="launcher:agent-trust-cli")
    measure.add_argument("--environment-file", default=None)

    connect = sub.add_parser("connect", help="signed object-state checks")
    json_flag(connect)
    connect_sub = connect.add_subparsers(dest="connect_command", required=True)

    def connect_parser(name: str, **kwargs: Any) -> argparse.ArgumentParser:
        target = connect_sub.add_parser(name, **kwargs)
        json_flag(target)
        return target

    connect_check = connect_parser("check", help="check one target object")
    connect_check.add_argument("--object", required=True)
    connect_check.add_argument("--url-template", default=None)

    gate = sub.add_parser("gate", help="authorize one action")
    json_flag(gate)
    gate_sub = gate.add_subparsers(dest="gate_command", required=True)

    def gate_parser(name: str, **kwargs: Any) -> argparse.ArgumentParser:
        target = gate_sub.add_parser(name, **kwargs)
        json_flag(target)
        return target

    check = gate_parser("check", help="authorize a credential and proof")
    check.add_argument("--credential-file", required=True)
    check.add_argument("--proof-file", required=True)
    check.add_argument("--action", required=True)
    check.add_argument("--resource", required=True)
    check.add_argument("--input-hash", required=True)
    check.add_argument("--grant-file", default=None)
    check.add_argument("--attestation-file", default=None)
    check.add_argument("--object-ref", default=None)
    check.add_argument("--require-object-state", action="store_true")
    check.add_argument("--url-template", default=None)

    verify_cmd = sub.add_parser("verify", help="verify a signed object offline")
    json_flag(verify_cmd)
    verify_sub = verify_cmd.add_subparsers(dest="verify_command", required=True)
    receipt_verify = verify_sub.add_parser("receipt", help="verify a receipt envelope")
    json_flag(receipt_verify)
    receipt_verify.add_argument("--file", required=True)
    receipt_verify.add_argument("--gate-key", default=None)

    evidence = sub.add_parser("evidence", help="local evidence log")
    json_flag(evidence)
    evidence_sub = evidence.add_subparsers(dest="evidence_command", required=True)
    evidence_verify = evidence_sub.add_parser("verify", help="verify the local evidence chain")
    json_flag(evidence_verify)
    evidence_verify.add_argument("--checkpoint-file", default=None)
    evidence_verify.add_argument("--anchor-file", default=None)
    evidence_checkpoint = evidence_sub.add_parser(
        "checkpoint", help="sign the current evidence head"
    )
    json_flag(evidence_checkpoint)
    evidence_checkpoint.add_argument("--anchor-file", default=None)
    evidence_export = evidence_sub.add_parser("export", help="export the local evidence bundle")
    json_flag(evidence_export)
    evidence_export.add_argument("--output", default=None)
    evidence_export.add_argument("--anchor-file", default=None)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return _dispatch(args)
    except AgentTrustError as exc:
        _emit(
            {"ok": False, "error": {"code": str(exc.reason), "message": str(exc)}},
            args,
        )
        return _exit_for(str(exc.reason))
    except FileNotFoundError as exc:
        _emit(
            {"ok": False, "error": {"code": "unavailable", "message": str(exc)}},
            args,
        )
        return EXIT_UNAVAILABLE
    except (ValueError, json.JSONDecodeError) as exc:
        _emit(
            {"ok": False, "error": {"code": "invalid_input", "message": str(exc)}},
            args,
        )
        return EXIT_USAGE


def _dispatch(args: argparse.Namespace) -> int:
    if args.command == "init":
        state = state_mod.init_state(
            args.state_dir,
            registry_id=args.registry_id,
            issuer_id=args.issuer_id,
            crypto_mode=args.crypto_mode,
        )
        _emit(
            {
                "ok": True,
                "state_dir": str(state.state_dir),
                "registry_id": state.registry_id,
                "issuer_id": state.issuer_id,
                "gate_id": state.gate_id,
                "crypto_mode": state.crypto_mode,
                "keys": {
                    "registry": state.registry_key.kid,
                    "authority": state.authority_key.kid,
                    "agent": state.agent_key.kid,
                    "gate": state.gate_key.kid,
                    "attest": state.attest_key.kid,
                    "connect": state.connect_key.kid,
                    "publisher": state.publisher_key.kid,
                },
            },
            args,
        )
        return EXIT_OK

    if args.command == "demo":
        result = _run_demo(args)
        _emit(result, args)
        return EXIT_OK if result["ok"] else EXIT_DENIED

    now = args.now if args.now is not None else int(time.time())

    if args.command == "verify" and args.gate_key is not None:
        result = _verify_command(
            args,
            crypto.TrustStore.from_public_keys(args.gate_key),
            now,
        )
        _emit(result, args)
        return EXIT_OK

    state = state_mod.load_state(args.state_dir)

    if args.command == "registry" and args.registry_command == "serve":
        local = state_mod.open_registry(state)
        try:
            if args.server_socket is not None and args.host is not None:
                raise ValueError("pass --socket or --host, not both")
            if args.server_socket is not None:
                serve_forever(local, args.server_socket, clock=lambda: int(time.time()))
            elif args.host is not None:
                if args.tls_cert is None or args.tls_key is None:
                    raise ValueError("--host needs --tls-cert and --tls-key")
                context = registry_tls.server_context(
                    args.tls_cert,
                    args.tls_key,
                    ca_file=args.tls_ca,
                    require_client_cert=args.tls_require_client_cert,
                )
                serve_tls_forever(
                    local,
                    args.host,
                    args.port,
                    context,
                    clock=lambda: int(time.time()),
                )
            else:
                raise ValueError("pass --socket or --host")
        finally:
            local.close()
        return EXIT_OK

    if args.command == "verify":
        result = _verify_command(
            args,
            crypto.TrustStore.from_public_key(state.gate_key),
            now,
        )
        _emit(result, args)
        return EXIT_OK

    if args.command == "evidence":
        result = _evidence_command(args, state, now)
        _emit(result, args)
        return EXIT_OK if result["ok"] else EXIT_VERIFICATION

    if args.command == "attest":
        result = _attest_command(args, state, now)
        _emit(result, args)
        return EXIT_OK

    if args.command == "connect":
        result = _connect_command(args, state, now)
        _emit(result, args)
        return EXIT_OK

    registry = state_mod.open_registry(
        state,
        args.socket,
        registry_url=args.registry_url,
        ca_file=args.registry_ca,
        cert_file=args.registry_cert,
        key_file=args.registry_key,
    )
    try:
        authority = state_mod.open_authority(state, registry)
        if args.command == "registry":
            result = _registry_command(args, state, registry, now)
        elif args.command == "authority":
            result = _authority_command(args, state, authority, now)
        elif args.command == "agent":
            result = _agent_command(args, state, now)
        elif args.command == "gate":
            result = _gate_command(args, state, registry, now)
        else:
            raise ValueError(f"unknown command {args.command!r}")
        _emit(result, args)
        if args.command == "gate" and not result["ok"]:
            return EXIT_DENIED
        return EXIT_OK
    finally:
        registry.close()


def _registry_command(
    args: argparse.Namespace,
    state: State,
    registry: Any,
    now: int,
) -> dict[str, Any]:
    command = args.registry_command
    if command == "register-principal":
        entity = {
            "kind": "principal",
            "id": args.id,
            "org": args.org,
            "status": args.status,
            "version": 0,
            "ext": {},
        }
        return {
            "ok": True,
            "entity": registry.register(entity, actor=args.actor, now=now),
        }
    if command == "register-account":
        entity = {
            "kind": "account",
            "id": args.id,
            "principal_id": args.principal,
            "handle": args.handle,
            "scope_ceiling": _json(args.scope),
            "status": args.status,
            "version": 0,
            "ext": {},
        }
        return {
            "ok": True,
            "entity": registry.register(entity, actor=args.actor, now=now),
        }
    if command == "publish-definition":
        entity = {
            "kind": "definition",
            "id": args.id,
            "account_id": args.account,
            "name": args.name,
            "harness": args.harness,
            "revision": args.revision,
            "digest": args.digest,
            "status": args.status,
            "version": 0,
            "ext": {},
            **publisher.fields(args.id, args.digest, state.publisher_key),
        }
        return {
            "ok": True,
            "entity": registry.register(entity, actor=args.actor, now=now),
        }
    if command == "register-instance":
        key = args.key
        if args.agent_key:
            key = state.agent_key.public_text
        if key is None:
            raise ValueError("pass --key or --agent-key")
        entity = {
            "kind": "instance",
            "id": args.id,
            "definition_id": args.definition,
            "key": key,
            "launched_at": now,
            "expires_at": args.expires_at or now + 86400,
            "attestation": args.attestation,
            "status": args.status,
            "version": 0,
            "ext": {},
        }
        return {
            "ok": True,
            "entity": registry.register(entity, actor=args.actor, now=now),
        }
    if command == "show":
        return {"ok": True, "entity": registry.get(args.id)}
    if command == "list":
        return {"ok": True, "entities": registry.list(args.kind)}
    if command == "snapshot":
        ids = None if args.ids is None else _comma(args.ids)
        return {
            "ok": True,
            "snapshot": registry.snapshot(ids, now=now, min_version=args.min_version),
        }
    if command == "events":
        return {"ok": True, "events": registry.events(args.since)}
    if command in {"suspend", "revoke", "retire", "deprecate"}:
        method = getattr(registry, command)
        return {"ok": True, "entity": method(args.id, actor=args.actor, now=now)}
    if command == "transfer":
        return {
            "ok": True,
            "entity": registry.transfer(
                args.account,
                args.principal,
                actor=args.actor,
                now=now,
            ),
        }
    if command == "narrow":
        return {
            "ok": True,
            "entity": registry.narrow(
                args.grant,
                _json(args.scope),
                actor=args.actor,
                now=now,
            ),
        }
    raise ValueError(f"unknown registry command {command!r}")


def _authority_command(
    args: argparse.Namespace,
    state: State,
    authority: Any,
    now: int,
) -> dict[str, Any]:
    command = args.authority_command
    if command == "issue-grant":
        envelope = authority.issue_grant(
            args.account,
            _json(args.scope),
            now=now,
            budget=_json(args.budget) if args.budget else None,
            delegation_depth=args.depth,
            parent_id=args.parent,
            delegable_to=_comma(args.delegable_to) if args.delegable_to else (),
            ttl=args.ttl,
        )
        return {"ok": True, "grant": envelope}
    if command == "issue-credential":
        key = args.key
        if args.agent_key:
            key = state.agent_key.public_text
        if key is None:
            raise ValueError("pass --key or --agent-key")
        attestation_evidence = (
            _read_json_file(args.attestation_file) if args.attestation_file is not None else None
        )
        envelope = authority.issue_credential(
            account_id=args.account,
            definition_id=args.definition,
            instance_id=args.instance,
            grant_id=args.grant,
            key=key,
            now=now,
            attestation=args.attestation,
            attestation_evidence=attestation_evidence,
            ttl=args.ttl,
        )
        return {"ok": True, "credential": envelope}
    raise ValueError(f"unknown authority command {command!r}")


def _agent_command(
    args: argparse.Namespace,
    state: State,
    now: int,
) -> dict[str, Any]:
    command = args.agent_command
    agent = state_mod.open_agent(state)
    if command == "load-credential":
        envelope = _read_json_file(args.file)
        trust = state_mod.issuer_trust_store(state, args.issuer_key)
        agent.load_credential(envelope, trust, now=now)
        path = state_mod.save_credential(state, envelope)
        return {
            "ok": True,
            "credential_path": str(path),
            "status": dataclasses.asdict(agent.status()),
        }
    if command == "proof":
        envelope = state_mod.load_credential(state)
        trust = state_mod.issuer_trust_store(state)
        agent.load_credential(envelope, trust, now=now)
        return {
            "ok": True,
            "proof": agent.proof(
                args.action,
                args.resource,
                args.input_hash,
                now=now,
                ttl=args.ttl,
            ),
        }
    if command == "status":
        if (state.state_dir / state_mod.AGENT_CREDENTIAL).exists():
            try:
                agent.load_credential(
                    state_mod.load_credential(state),
                    state_mod.issuer_trust_store(state),
                    now=now,
                )
            except AgentTrustError as exc:
                return {
                    "ok": True,
                    "status": dataclasses.asdict(agent.status()),
                    "credential_error": str(exc.reason),
                }
        return {"ok": True, "status": dataclasses.asdict(agent.status())}
    if command == "rotate":
        old_kid = state.agent_key.kid
        new_key = crypto.generate_keypair(state.agent_key.alg)
        state_mod.save_key(state.state_dir / state_mod.AGENT_KEY, new_key)
        credential_path = state.state_dir / state_mod.AGENT_CREDENTIAL
        if credential_path.exists():
            credential_path.unlink()
        return {
            "ok": True,
            "old_kid": old_kid,
            "new_public_key": new_key.public_text,
            "new_kid": new_key.kid,
            "crypto_mode": new_key.alg,
        }
    if command == "allowlist":
        scope_value = scope_mod.Scope.from_dict(_json(args.scope))
        path = state_mod.save_allowlist(state, scope_value)
        return {"ok": True, "allowlist_path": str(path), "scope": scope_value.to_dict()}
    raise ValueError(f"unknown agent command {command!r}")


def _attest_command(
    args: argparse.Namespace,
    state: State,
    now: int,
) -> dict[str, Any]:
    if args.attest_command != "measure":
        raise ValueError(f"unknown attest command {args.attest_command!r}")
    if (args.manifest_file is None) == (args.definition_digest is None):
        raise ValueError("pass exactly one of --manifest-file or --definition-digest")
    definition = (
        _read_json_file(args.manifest_file)
        if args.manifest_file is not None
        else args.definition_digest
    )
    environment = (
        _read_json_file(args.environment_file) if args.environment_file is not None else None
    )
    adapter = state_mod.open_attestation(state, strength=args.strength, launcher=args.launcher)
    envelope = adapter.measure(
        definition,
        args.instance,
        now=now,
        environment=environment,
    )
    return {"ok": True, "attestation": envelope}


def _connect_command(
    args: argparse.Namespace,
    state: State,
    now: int,
) -> dict[str, Any]:
    if args.connect_command != "check":
        raise ValueError(f"unknown connect command {args.connect_command!r}")
    service = state_mod.open_connect(
        state,
        github_token=os.environ.get("GITHUB_TOKEN"),
        url_template=args.url_template,
    )
    return {"ok": True, "statement": service.check(args.object, now=now)}


def _gate_command(
    args: argparse.Namespace,
    state: State,
    registry: Any,
    now: int,
) -> dict[str, Any]:
    if args.gate_command != "check":
        raise ValueError(f"unknown gate command {args.gate_command!r}")
    credential = _read_json_file(args.credential_file)
    proof = _read_json_file(args.proof_file)
    request: dict[str, Any] = {
        "action": args.action,
        "resource": args.resource,
        "input_hash": args.input_hash,
    }
    if args.grant_file is not None:
        request["grant"] = _read_json_file(args.grant_file)
    if args.attestation_file is not None:
        request["attestation"] = _read_json_file(args.attestation_file)
    if args.object_ref is not None:
        request["object_ref"] = args.object_ref
    if args.require_object_state:
        request["require_object_state"] = True
    object_state = None
    if args.object_ref is not None or args.require_object_state:
        object_state = state_mod.open_connect(
            state,
            github_token=os.environ.get("GITHUB_TOKEN"),
            url_template=args.url_template,
        )
    gate = state_mod.open_gate(state, registry, object_state=object_state)
    decision = gate.authorize(
        credential=credential,
        proof=proof,
        request=request,
        now=now,
    )
    return {"ok": decision.allowed, "decision": decision.to_dict()}


def _verify_command(
    args: argparse.Namespace,
    gate_store: crypto.TrustStore,
    now: int,
) -> dict[str, Any]:
    if args.verify_command != "receipt":
        raise ValueError(f"unknown verify command {args.verify_command!r}")
    envelope = _read_json_file(args.file)
    receipt = verify.receipt(envelope, gate_store, now=now)
    return {"ok": True, "receipt": receipt.model_dump(mode="json")}


def _evidence_command(
    args: argparse.Namespace,
    state: State,
    now: int,
) -> dict[str, Any]:
    store = state_mod.open_evidence(state)
    try:
        if args.evidence_command == "verify":
            checkpoint = (
                _read_json_file(args.checkpoint_file) if args.checkpoint_file is not None else None
            )
            report = store.verify(checkpoint=checkpoint, now=now)
            return {"ok": report.ok, **report.to_dict()}
        if args.evidence_command == "checkpoint":
            return {
                "ok": True,
                "checkpoint": store.signed_checkpoint(
                    state.gate_key,
                    now=now,
                    gate_id=state.gate_id,
                ),
            }
        if args.evidence_command == "export":
            bundle = store.export(
                now=now,
                checkpoint=store.signed_checkpoint(
                    state.gate_key,
                    now=now,
                    gate_id=state.gate_id,
                ),
            )
            if args.output is not None:
                path = Path(args.output)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(
                    json.dumps(bundle, indent=2, sort_keys=True) + "\n",
                    encoding="utf-8",
                )
                return {"ok": True, "output": str(path)}
            return {"ok": True, "bundle": bundle}
        raise ValueError(f"unknown evidence command {args.evidence_command!r}")
    finally:
        store.close()


def _run_demo(args: argparse.Namespace) -> dict[str, Any]:
    now = args.now if args.now is not None else int(time.time())
    with tempfile.TemporaryDirectory(prefix="agent-trust-demo-") as tmp:
        state = state_mod.init_state(tmp, crypto_mode=args.crypto_mode)
        registry = state_mod.open_registry(state)
        evidence = state_mod.open_evidence(state)
        try:
            authority = state_mod.open_authority(state, registry)
            agent = state_mod.open_agent(state)
            gate = state_mod.open_gate(state, registry, evidence=evidence)
            checks: dict[str, bool] = {}
            checks.update(_run_demo_checks(registry, authority, agent, gate, evidence, state, now))
            return {
                "ok": all(checks.values()),
                "checks": checks,
                "registry_id": state.registry_id,
                "issuer_id": state.issuer_id,
                "gate_id": state.gate_id,
                "crypto_mode": state.crypto_mode,
                "registry_version": registry.version,
                "evidence_receipts": len(evidence.list()),
                "state": "temporary",
            }
        finally:
            evidence.close()
            registry.close()


def _run_demo_checks(
    registry: Registry,
    authority: Any,
    agent: Any,
    gate: Gate,
    evidence: Any,
    state: State,
    now: int,
) -> dict[str, bool]:
    principal = {
        "kind": "principal",
        "id": "principal:ian@acme",
        "org": "acme",
        "status": "active",
        "version": 0,
        "ext": {},
    }
    scope_value = {
        "capabilities": [{"action": "github.issue.read", "resource": "repo:acme/**"}],
        "constraints": {"tokens": 1000},
    }
    account = {
        "kind": "account",
        "id": "account:deploy-bot",
        "principal_id": "principal:ian@acme",
        "handle": "deploy-bot@open-refinery.agent",
        "scope_ceiling": scope_value,
        "status": "active",
        "version": 0,
        "ext": {},
    }
    child_account = {
        "kind": "account",
        "id": "account:child-bot",
        "principal_id": "principal:ian@acme",
        "handle": "child-bot@open-refinery.agent",
        "scope_ceiling": scope_value,
        "status": "active",
        "version": 0,
        "ext": {},
    }
    manifest = DefinitionManifest(
        model="gpt-5",
        prompt="You are a release bot.",
        tools=("github.issue.read",),
        config={"temperature": 0},
        harness="open-refinery",
    )
    definition = {
        "kind": "definition",
        "id": "definition:deploy-bot@1",
        "account_id": "account:deploy-bot",
        "name": "deploy-bot",
        "harness": "open-refinery",
        "revision": 1,
        "digest": manifest.digest(),
        "status": "published",
        "version": 0,
        "ext": {},
        **publisher.fields(
            "definition:deploy-bot@1",
            manifest.digest(),
            state.publisher_key,
        ),
    }
    instance = {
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
    }
    for entity in (principal, account, child_account, definition, instance):
        registry.register(entity, actor="operator:demo", now=now)

    grant_envelope = authority.issue_grant(
        "account:deploy-bot",
        scope_value,
        now=now,
        budget={"tokens": 1000},
        delegation_depth=2,
        delegable_to=["account:child-bot"],
    )
    grant_id = grant_envelope["payload"]["id"]
    attest_adapter = AttestationAdapter(
        state.attest_key,
        strength="launcher",
        launcher="launcher:open-refinery",
    )
    attestation_evidence = attest_adapter.measure(manifest, "instance:run-01", now=now)
    credential_envelope = authority.issue_credential(
        account_id="account:deploy-bot",
        definition_id="definition:deploy-bot@1",
        instance_id="instance:run-01",
        grant_id=grant_id,
        key=agent.public_key,
        now=now,
        attestation_evidence=attestation_evidence,
    )
    agent.load_credential(credential_envelope, authority.trust_store, now=now)
    input_hash = "sha256:" + "55" * 32
    request = {
        "action": "github.issue.read",
        "resource": "repo:acme/widgets",
        "input_hash": input_hash,
        "grant": grant_envelope,
        "attestation": attestation_evidence,
    }
    proof_envelope = agent.proof(
        request["action"], request["resource"], request["input_hash"], now=now
    )
    checks = {
        "proof_verifies": True,
    }
    try:
        verify.proof(
            proof_envelope,
            credential=credential_envelope["payload"],
            request=request,
            now=now,
        )
    except AgentTrustError:
        checks["proof_verifies"] = False

    status = dataclasses.asdict(agent.status())
    checks["private_key_not_exported"] = not hasattr(
        agent, "private_key"
    ) and "private" not in json.dumps(status)

    gate_decision = gate.authorize(
        credential=credential_envelope,
        proof=proof_envelope,
        request=request,
        now=now + 1,
    )
    checks["gate_allows"] = gate_decision.allowed
    checks["gate_receipt_verifies"] = _receipt_verifies(gate, gate_decision.receipt, now + 2)
    checks["tampered_receipt_denied"] = _tampered_receipt_rejected(
        gate, gate_decision.receipt, now + 2
    )
    no_sink = Gate(
        registry,
        authority_store=gate.authority_store,
        registry_store=gate.registry_store,
        key=gate.key,
        config=gate.config,
        evidence=None,
    )
    no_sink_decision = no_sink.authorize(
        credential=credential_envelope,
        proof=proof_envelope,
        request=request,
        now=now + 1,
    )
    checks["missing_receipt_sink_denies"] = (
        not no_sink_decision.allowed and no_sink_decision.reason == "receipt_required"
    )

    checks["attestation_evidence_verifies"] = _succeeds(
        lambda: verify_evidence(
            attestation_evidence,
            crypto.TrustStore.from_public_key(state.attest_key),
            minimum="launcher",
            now=now + 1,
        )
    )
    other_manifest = DefinitionManifest(
        model="gpt-5",
        prompt="A different release bot.",
        tools=("github.issue.read",),
        config={"temperature": 1},
        harness="open-refinery",
    )
    other_evidence = attest_adapter.measure(other_manifest, "instance:run-01", now=now)
    mismatch_proof = agent.proof(
        request["action"],
        request["resource"],
        request["input_hash"],
        now=now + 1,
    )
    mismatch_decision = gate.authorize(
        credential=credential_envelope,
        proof=mismatch_proof,
        request={**request, "attestation": other_evidence},
        now=now + 1,
    )
    checks["gate_denies_mismatched_definition"] = (
        not mismatch_decision.allowed and mismatch_decision.reason == "attestation_invalid"
    )

    self_adapter = AttestationAdapter(state.attest_key, strength="self")
    self_evidence = self_adapter.measure(manifest, "instance:run-01", now=now)
    launcher_gate = Gate(
        registry,
        authority_store=gate.authority_store,
        registry_store=gate.registry_store,
        key=gate.key,
        config=GateConfig(
            gate_id=gate.config.gate_id,
            min_attestation=models.AttestationStrength.LAUNCHER,
        ),
        attestation_store=crypto.TrustStore.from_public_key(state.attest_key),
        evidence=evidence,
    )
    self_proof = agent.proof(
        request["action"],
        request["resource"],
        request["input_hash"],
        now=now + 1,
    )
    self_decision = launcher_gate.authorize(
        credential=credential_envelope,
        proof=self_proof,
        request={**request, "attestation": self_evidence},
        now=now + 1,
    )
    checks["self_launch_denied"] = (
        not self_decision.allowed and self_decision.reason == "attestation_too_weak"
    )

    active_connect = ConnectService(state.connect_key, {"github": StaticConnector("active")})
    active_gate = state_mod.open_gate(
        state, registry, evidence=evidence, object_state=active_connect
    )
    object_request = {
        **request,
        "object_ref": "github:acme/widgets",
        "require_object_state": True,
    }
    active_proof = agent.proof(
        request["action"],
        request["resource"],
        request["input_hash"],
        now=now + 1,
    )
    active_decision = active_gate.authorize(
        credential=credential_envelope,
        proof=active_proof,
        request=object_request,
        now=now + 1,
    )
    checks["object_state_active_allows"] = active_decision.allowed

    suspended_connect = ConnectService(state.connect_key, {"github": StaticConnector("suspended")})
    suspended_gate = state_mod.open_gate(
        state, registry, evidence=evidence, object_state=suspended_connect
    )
    suspended_proof = agent.proof(
        request["action"],
        request["resource"],
        request["input_hash"],
        now=now + 1,
    )
    suspended_decision = suspended_gate.authorize(
        credential=credential_envelope,
        proof=suspended_proof,
        request=object_request,
        now=now + 1,
    )
    checks["object_state_suspended_denied"] = (
        not suspended_decision.allowed and suspended_decision.reason == "object_state_suspended"
    )

    stale_service = ConnectService(
        state.connect_key,
        {"github": StaticConnector("active")},
        ttl=5,
    )
    stale_statement = stale_service.check("github:acme/widgets", now=now + 1)

    class _FixedConnect:
        def __init__(self, statement):
            self.statement = statement

        def check(self, object_ref, *, now):
            return self.statement

    stale_gate = Gate(
        registry,
        authority_store=gate.authority_store,
        registry_store=gate.registry_store,
        key=gate.key,
        config=GateConfig(gate_id=gate.config.gate_id),
        object_state=_FixedConnect(stale_statement),
        object_state_store=crypto.TrustStore.from_public_key(state.connect_key),
        attestation_store=crypto.TrustStore.from_public_key(state.attest_key),
        evidence=evidence,
    )
    stale_proof = agent.proof(
        request["action"],
        request["resource"],
        request["input_hash"],
        now=now + 7,
    )
    stale_decision = stale_gate.authorize(
        credential=credential_envelope,
        proof=stale_proof,
        request=object_request,
        now=now + 7,
    )
    checks["object_state_stale_denied"] = (
        not stale_decision.allowed and stale_decision.reason == "object_state_stale"
    )

    down_connect = ConnectService(
        state.connect_key,
        {"github": StaticConnector("active", error=ConnectorUnavailable("github is down"))},
    )
    down_gate = state_mod.open_gate(state, registry, evidence=evidence, object_state=down_connect)
    down_proof = agent.proof(
        request["action"],
        request["resource"],
        request["input_hash"],
        now=now + 1,
    )
    down_decision = down_gate.authorize(
        credential=credential_envelope,
        proof=down_proof,
        request=object_request,
        now=now + 1,
    )
    checks["connector_outage_denied"] = (
        not down_decision.allowed and down_decision.reason == "object_state_unknown"
    )

    child_scope = {
        "capabilities": [{"action": "github.issue.read", "resource": "repo:acme/*"}],
        "constraints": {"tokens": 500},
    }
    child_grant = authority.delegate_grant(
        grant_id,
        "account:child-bot",
        child_scope,
        now=now,
        budget={"tokens": 500},
        delegation_depth=1,
    )
    checks["delegation_valid"] = child_grant["payload"]["parent"] == grant_id

    wider_scope = {
        "capabilities": [{"action": "github.issue.read", "resource": "repo:**"}],
        "constraints": {"tokens": 500},
    }
    checks["delegation_widen_denied"] = _expect_error(
        lambda: authority.delegate_grant(
            grant_id,
            "account:child-bot",
            wider_scope,
            now=now,
            budget={"tokens": 500},
            delegation_depth=1,
        ),
        "scope_denied",
    )

    child_grant_id = child_grant["payload"]["id"]
    before_env, _ = registry.read_snapshot([child_grant_id], now=now + 1)
    narrower_scope = {
        "capabilities": [{"action": "github.issue.read", "resource": "repo:acme/widgets"}],
        "constraints": {"tokens": 100},
    }
    registry.narrow(child_grant_id, narrower_scope, actor="operator:demo", now=now + 2)
    after_env, after_snapshot = registry.read_snapshot([child_grant_id], now=now + 2)
    checks["two_state_old_read_rejected"] = _snapshot_denied(
        before_env, registry.trust_store, now + 3, after_snapshot, "registry_rollback"
    )
    try:
        verify.snapshot(
            after_env,
            registry.trust_store,
            now=now + 3,
            last_seen=verify.SeenSnapshot.from_snapshot(after_snapshot),
        )
        checks["two_state_new_read_accepted"] = True
    except AgentTrustError:
        checks["two_state_new_read_accepted"] = False

    before_revoke_env, _ = registry.read_snapshot(now=now + 4)
    registry.revoke(grant_id, actor="operator:demo", now=now + 5)
    after_revoke_env, after_revoke_snapshot = registry.read_snapshot(now=now + 5)
    checks["snapshot_replay_denied"] = _snapshot_denied(
        before_revoke_env,
        registry.trust_store,
        now + 6,
        after_revoke_snapshot,
        "registry_rollback",
    )
    try:
        verify.snapshot(
            after_revoke_env,
            registry.trust_store,
            now=now + 6,
            last_seen=verify.SeenSnapshot.from_snapshot(after_revoke_snapshot),
        )
        checks["current_snapshot_accepted"] = True
    except AgentTrustError:
        checks["current_snapshot_accepted"] = False

    checks["revoked_grant_denied"] = _expect_error(
        lambda: authority.issue_credential(
            account_id="account:deploy-bot",
            definition_id="definition:deploy-bot@1",
            instance_id="instance:run-01",
            grant_id=grant_id,
            key=agent.public_key,
            now=now + 6,
        ),
        "entity_not_active",
    )

    revoked_proof = agent.proof(
        request["action"],
        request["resource"],
        request["input_hash"],
        now=now + 6,
    )
    revoked_decision = gate.authorize(
        credential=credential_envelope,
        proof=revoked_proof,
        request=request,
        now=now + 7,
    )
    checks["gate_denies_revoked_grant"] = (
        not revoked_decision.allowed and revoked_decision.reason == "entity_not_active"
    )
    checks["deny_receipt_verifies"] = _receipt_verifies(gate, revoked_decision.receipt, now + 8)

    registry.suspend("account:child-bot", actor="operator:demo", now=now + 7)
    checks["inactive_account_denied"] = _expect_error(
        lambda: authority.delegate_grant(
            child_grant_id,
            "account:child-bot",
            narrower_scope,
            now=now + 7,
            budget={"tokens": 100},
            delegation_depth=0,
        ),
        "entity_not_active",
    )

    registry.deprecate("definition:deploy-bot@1", actor="operator:demo", now=now + 8)
    checks["unpublished_definition_denied"] = _expect_error(
        lambda: authority.issue_credential(
            account_id="account:deploy-bot",
            definition_id="definition:deploy-bot@1",
            instance_id="instance:run-01",
            grant_id=grant_id,
            key=agent.public_key,
            now=now + 8,
        ),
        "definition_not_published",
    )
    checks["evidence_chain_verifies"] = evidence.verify().ok
    return checks


def _receipt_verifies(gate: Gate, receipt: dict[str, Any] | None, now: int) -> bool:
    if receipt is None:
        return False
    try:
        gate.verify_receipt(receipt, now=now)
        return True
    except AgentTrustError:
        return False


def _tampered_receipt_rejected(gate: Gate, receipt: dict[str, Any] | None, now: int) -> bool:
    if receipt is None:
        return False
    tampered = copy.deepcopy(receipt)
    tampered["payload"]["reason"] = "tampered"
    try:
        gate.verify_receipt(tampered, now=now)
    except AgentTrustError:
        return True
    return False


def _snapshot_denied(
    envelope: dict[str, Any],
    trust_store: crypto.TrustStore,
    now: int,
    seen_snapshot: models.Snapshot,
    expected: str,
) -> bool:
    try:
        verify.snapshot(
            envelope,
            trust_store,
            now=now,
            last_seen=verify.SeenSnapshot.from_snapshot(seen_snapshot),
        )
    except AgentTrustError as exc:
        return str(exc.reason) == expected
    return False


def _succeeds(action: Any) -> bool:
    try:
        action()
        return True
    except AgentTrustError:
        return False


def _expect_error(action: Any, expected: str) -> bool:
    try:
        action()
    except AgentTrustError as exc:
        return str(exc.reason) == expected
    return False


def _json(value: str) -> Any:
    return json.loads(value)


def _comma(value: str) -> list[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


def _read_json_file(path: str) -> dict[str, Any]:
    if path == "-":
        return json.load(sys.stdin)
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _emit(data: dict[str, Any], args: argparse.Namespace) -> None:
    print(json.dumps(data, indent=None if args.json else 2, sort_keys=True))


def _exit_for(code: str) -> int:
    if code in VERIFICATION_CODES:
        return EXIT_VERIFICATION
    if code in UNAVAILABLE_CODES:
        return EXIT_UNAVAILABLE
    if code in DENIED_CODES:
        return EXIT_DENIED
    return EXIT_ERROR
