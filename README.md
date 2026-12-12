# Signet

Signet is an open profile, a conformance suite, and a Python reference
implementation for delegated agent authority. It separates four things that are
usually collapsed:

- **Identity**: a short-lived credential that binds a process key to a
  principal, an account, and a definition.
- **Authority**: mutable facts about who owns what, what a grant covers now, and
  whether an entity is still active.
- **Enforcement**: a gate that decides one action and fails closed.
- **Evidence**: a signed receipt that a third party can verify.

The central rule is that a signature proves origin, not current truth. A
credential is immutable. The registry is mutable and signs versioned snapshots.
The gate re-derives current state at the action boundary and records a receipt.

## Status

Phases 0, 1, and 2 are implemented. The profile, core, conformance suite,
registry, authority, agent sidecar, gate, evidence log, and CLI are present.
Attestation adapters, object-state connectors, and Open Refinery integration are
next. This is not production software.

## What is in this repository

```text
spec/                         Normative profile, schemas, vectors, fixtures
packages/
  signet-core/                Pure primitives: SCJ, Ed25519, scopes, models
  signet-registry/            SQLite directory, events, signed snapshots, Unix socket
  signet-authority/           Credential and grant issuance over the registry
  signet-agent/               Instance key custody, credential cache, proofs
  signet-gate/                Ordered verification, one decision, receipts
  signet-evidence/            Append-only receipts, hash chain, verify, export
  signet-cli/                 Operator CLI and end-to-end demo
  signet-conformance/         Fixture runner and CLI
decisions/                    Durable design decisions
docs/                         Architecture and phase notes
tests/                        Unit, property, contract, conformance, and integration tests
```

The product phases:

| Phase | Products | Status |
|---|---|---|
| 0 | Spec, core, conformance | Complete |
| 1 | Registry, authority, agent, CLI | Complete |
| 2 | Gate, evidence, CLI verification | Complete |
| 3 | Attest, connect | Next |
| 4 | Open Refinery integration | Planned |

## Quickstart

```bash
uv sync
uv run pytest
uv run signet demo
uv run signet-conformance run
```

`signet demo` runs the local loop in a temporary directory and prints a JSON
report. All checks must be `true`.

## Local loop

```bash
signet init
signet registry register-principal --id principal:ian@acme --org acme
signet registry register-account   --id account:deploy-bot   --principal principal:ian@acme   --handle deploy-bot@open-refinery.agent   --scope '{"capabilities":[{"action":"github.issue.read","resource":"repo:acme/**"}],"constraints":{"tokens":1000}}'
signet registry publish-definition   --id definition:deploy-bot@1   --account account:deploy-bot   --name deploy-bot   --harness open-refinery   --digest sha256:abababababababababababababababababababababababababababababababab
signet registry register-instance   --id instance:run-01   --definition definition:deploy-bot@1   --agent-key   --attestation launcher
signet authority issue-grant   --account account:deploy-bot   --scope '{"capabilities":[{"action":"github.issue.read","resource":"repo:acme/**"}],"constraints":{"tokens":1000}}'   --budget '{"tokens":1000}'   --depth 2   --delegable-to account:child-bot
signet authority issue-credential   --account account:deploy-bot   --definition definition:deploy-bot@1   --instance instance:run-01   --grant grant:<id>   --agent-key
```

The credential is printed as a signed envelope. Save it, then:

```bash
signet agent load-credential --file credential.json
signet agent proof   --action github.issue.read   --resource repo:acme/widgets   --input-hash sha256:5555555555555555555555555555555555555555555555555555555555555555
```

Save the proof envelope and run the gate:

```bash
signet gate check   --credential-file credential.json   --proof-file proof.json   --action github.issue.read   --resource repo:acme/widgets   --input-hash sha256:5555555555555555555555555555555555555555555555555555555555555555
signet evidence verify
signet evidence export --output bundle.json
```

Every command writes JSON. Global flags (`--state-dir`, `--json`, `--now`,
`--actor`, `--socket`) go before the command. Exit codes: `0` success, `2`
usage, `3` denied, `4` unavailable, `5` verification failed.

## Gate and evidence

The gate verifies, in order:

1. credential signature and time window;
2. proof of possession and its binding to the request;
3. proof nonce replay;
4. signed registry snapshot freshness, rollback, and equivocation;
5. principal, account, definition, instance, and grant bindings;
6. attestation strength;
7. delegation chain and attenuation;
8. effective scope;
9. object state, when required;
10. policy;
11. receipt emission.

It fails closed at every step and emits a receipt for allow and deny. The
receipt is signed by the gate key and appended to the evidence log. The evidence
log is an append-only SQLite table with a hash chain. `signet evidence verify`
checks the signatures and the chain. `signet evidence export` writes a
self-contained bundle; trust anchors stay with the auditor.

## Two-process Unix socket

The registry can serve the same contract over a Unix socket:

```bash
# terminal 1
signet init
signet registry serve --socket /tmp/signet.sock

# terminal 2, same state directory
signet --socket /tmp/signet.sock registry snapshot
signet --socket /tmp/signet.sock registry register-principal   --id principal:remote@acme --org acme
```

The socket is mode `0600`. The local adapter uses HTTP/JSON; mTLS and operator
tokens are Phase 5 work. The authority and gate accept either the local registry
or the socket client because both implement the same `snapshot` and `register`
surface.

## Library use

### Core

```python
from signet import canonical, crypto

payload = {"a": 2, "b": 1}
assert canonical.encode(payload) == b'{"a":2,"b":1}'

pair = crypto.generate_keypair()
envelope = crypto.sign(
    {"type": "signet.test.payload.v1", "value": 42},
    "signet.test.payload.v1",
    pair,
)
verified = crypto.verify(
    envelope,
    "signet.test.payload.v1",
    crypto.TrustStore.from_public_keys(pair.public_text),
)
```

A verifier always receives the clock. Core never reads one implicitly.

### Registry, authority, agent, gate, evidence

```python
from signet import crypto
from signet_agent import AgentSidecar
from signet_authority import Authority, AuthorityConfig, LocalEd25519Signer
from signet_evidence import EvidenceStore
from signet_gate import Gate, GateConfig
from signet_registry import Registry, Store

registry = Registry(
    Store("registry.db"),
    crypto.generate_keypair(),
    registry_id="registry:acme",
)
authority = Authority(
    LocalEd25519Signer(crypto.generate_keypair()),
    registry,
    registry.trust_store,
    config=AuthorityConfig(issuer_id="authority:acme"),
    registry_id="registry:acme",
)
evidence = EvidenceStore("evidence.db", gate_trust_store)
gate = Gate(
    registry,
    authority_store=authority.trust_store,
    registry_store=registry.trust_store,
    key=gate_key,
    config=GateConfig(gate_id="gate:acme"),
    evidence=evidence,
)
decision = gate.authorize(
    credential=credential_envelope,
    proof=proof_envelope,
    request={"action": "...", "resource": "...", "input_hash": "sha256:..."},
    now=1_786_000_002,
)
```

The CLI and the demo show the full sequence.

## The profile

- [Specification overview](spec/README.md)
- [Canonical JSON](spec/01-canonical-json.md)
- [Envelope and keys](spec/02-envelope.md)
- [Scope grammar](spec/03-scope.md)
- [Signed snapshots](spec/04-snapshots.md)
- [Verification order and deny codes](spec/05-verification.md)
- [Conformance suite](spec/06-conformance.md)
- [Architecture](docs/architecture.md)
- [Phase 1 report](docs/phase-1.md)
- [Phase 2 report](docs/phase-2.md)

The research space that produced this profile is
[`tacoda/agent-registries`](../agent-registries). The profile here is the
durable, implementation-facing part; the research space remains the place for
product direction and open questions.

## Design rules

1. One product, one question. Products compose over signed JSON, not by
   importing each other.
2. Core is pure. No network, database, key store, clock, or policy.
3. Products take `now` from the caller. Only the CLI and the Unix-socket server
   read a clock at the edge.
4. The registry never signs a credential and never accepts an agent account as
   a writer.
5. The authority never holds mutable scope as its source of truth. It reads a
   fresh signed snapshot.
6. The gate fails closed and emits a receipt for allow and deny.
7. The evidence log is append-only. Trust anchors are pinned by the auditor,
   not shipped in the bundle.
8. The agent sidecar never exports its private key.
9. The verifier runs outside the agent's write scope. That is a deployment
   property, not a file format.
10. The spec is normative. If an implementation disagrees, the conformance suite
    decides which is wrong.

## Naming

- Repository and project: **Signet**
- Python import package: `signet`
- PyPI distribution: `signetlib` (proposed; `signet` is taken)
- CLI: `signet`, `signet-conformance`

## License

Apache-2.0. Documentation and schemas are intended to be contributed under
CC-BY-4.0 when the profile moves to a neutral home.
