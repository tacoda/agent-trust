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
The gate re-derives current state at the action boundary.

## Status

Phase 0 and Phase 1 are implemented. The profile, the pure core, the
conformance suite, the registry, the authority, the agent sidecar, and the CLI
are present. The gate, evidence log, attestation adapters, object-state broker,
and Open Refinery integration are next. This is not production software.

## What is in this repository

```text
spec/                         Normative profile, schemas, vectors, fixtures
packages/
  signet-core/                Pure primitives: SCJ, Ed25519, scopes, models
  signet-registry/            SQLite directory, events, signed snapshots, Unix socket
  signet-authority/           Credential and grant issuance over the registry
  signet-agent/               Instance key custody, credential cache, proofs
  signet-cli/                 Operator CLI and end-to-end demo
  signet-conformance/         Fixture runner and CLI
decisions/                    Durable design decisions
docs/                         Architecture and phase notes
tests/                        Unit, property, contract, conformance, and integration tests
```

The planned product phases:

| Phase | Products | Status |
|---|---|---|
| 0 | Spec, core, conformance | Complete |
| 1 | Registry, authority, agent, CLI | Complete |
| 2 | Gate, evidence, CLI verification | Next |
| 3 | Attest, connect | Planned |
| 4 | Open Refinery integration | Planned |

## Quickstart

```bash
uv sync
uv run pytest
uv run signet demo
uv run signet-conformance run
```

Build the packages:

```bash
uv build --all-packages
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

Every command writes JSON. Global flags (`--state-dir`, `--json`, `--now`,
`--actor`, `--socket`) go before the command. Exit codes: `0` success, `2`
usage, `3` denied, `4` unavailable, `5` verification failed.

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
tokens are Phase 5 work. The authority accepts either the local registry or the
socket client because both implement the same `snapshot` and `register` surface.

## Library use

### Core

```python
from signet import canonical, crypto, models, scope, verify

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

### Registry, authority, agent

```python
from signet import crypto, verify
from signet_agent import AgentSidecar
from signet_authority import Authority, AuthorityConfig, LocalEd25519Signer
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
sidecar = AgentSidecar()

# Register the directory, then issue a grant and credential.
# The CLI and the demo show the full sequence.
```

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
6. The agent sidecar never exports its private key.
7. The verifier runs outside the agent's write scope. That is a deployment
   property, not a file format.
8. Fail closed. A missing dependency or an unverifiable claim is a denial.
9. The spec is normative. If an implementation disagrees, the conformance suite
   decides which is wrong.

## Naming

- Repository and project: **Signet**
- Python import package: `signet`
- PyPI distribution: `signetlib` (proposed; `signet` is taken)
- CLI: `signet`, `signet-conformance`

## License

Apache-2.0. Documentation and schemas are intended to be contributed under
CC-BY-4.0 when the profile moves to a neutral home.
