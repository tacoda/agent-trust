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

Phase 0 foundation. The profile and the core library are usable; the registry,
authority, agent, gate, evidence, attest, and connect products are not built
yet. This is not production software.

## What is in this repository

```text
spec/                         Normative profile, schemas, vectors, fixtures
packages/
  signet-core/                Pure primitives: SCJ, Ed25519, scopes, models
  signet-conformance/         Fixture runner and CLI
decisions/                    Durable design decisions
tests/                        Unit, property, contract, and conformance tests
```

The planned product packages, in build order:

| Phase | Products |
|---|---|
| 0 | Spec, core, conformance (this repository's current state) |
| 1 | Registry, authority, agent, CLI |
| 2 | Gate, evidence, CLI verification |
| 3 | Attest, connect |
| 4 | Open Refinery integration |

## Quickstart

```bash
uv sync
uv run pytest
uv run signet-conformance run
```

Build the packages:

```bash
uv build --all-packages
```

## Library use

```python
from signet import canonical, crypto, models, scope, verify

# Canonical bytes for signing.
payload = {"a": 2, "b": 1}
assert canonical.encode(payload) == b'{"a":2,"b":1}'

# A key pair and a signed envelope.
pair = crypto.generate_keypair()
credential = models.CredentialPayload(
    iss="authority:acme",
    sub={
        "principal": "principal:ian@acme",
        "account": "account:deploy-bot",
        "definition": "sha256:" + "00" * 32,
        "instance": "instance:run-01",
    },
    key=pair.public_text,
    attestation=models.AttestationStrength.LAUNCHER,
    status="registry:acme/accounts/deploy-bot",
    iat=1_786_000_000,
    exp=1_786_000_900,
    nonce="nonce-credential-01",
)
envelope = crypto.sign(
    credential.model_dump(mode="json"),
    models.CREDENTIAL_TYPE,
    pair,
)
verified = verify.credential(
    envelope,
    crypto.TrustStore.from_public_keys(pair.public_text),
    now=1_786_000_001,
)
```

A verifier always receives the clock. Core never reads one implicitly.

## Scope example

```python
from signet import scope

parent = scope.Scope.from_dict(
    {
        "capabilities": [
            {"action": "github.issue.read", "resource": "repo:acme/*"},
        ],
        "constraints": {"tokens": 100000},
    }
)
child = scope.Scope.from_dict(
    {
        "capabilities": [
            {"action": "github.issue.read", "resource": "repo:acme/*"},
        ],
        "constraints": {"tokens": 50000},
    }
)
assert scope.subset(child, parent)
assert scope.effective(child, None, parent).constraints == {"tokens": 50000}
```

## The profile

- [Specification overview](spec/README.md)
- [Canonical JSON](spec/01-canonical-json.md)
- [Envelope and keys](spec/02-envelope.md)
- [Scope grammar](spec/03-scope.md)
- [Signed snapshots](spec/04-snapshots.md)
- [Verification order and deny codes](spec/05-verification.md)
- [Conformance suite](spec/06-conformance.md)

The research space that produced this profile is
[`tacoda/agent-registries`](../agent-registries). The profile here is the
durable, implementation-facing part; the research space remains the place for
product direction and open questions.

## Design rules

1. One product, one question. Products compose over signed JSON, not by
   importing each other.
2. Core is pure. No network, database, key store, clock, or policy.
3. The verifier runs outside the agent's write scope. That is a deployment
   property, not a file format.
4. Fail closed. A missing dependency or an unverifiable claim is a denial.
5. A receipt records the decision and the evidence used. A third party can
   verify it without trusting the operator's logs.
6. The spec is normative. If an implementation disagrees, the conformance suite
   decides which is wrong.

## Naming

- Repository and project: **Signet**
- Python import package: `signet`
- PyPI distribution: `signetlib` (proposed; `signet` is taken)
- CLI: `signet` (planned), `signet-conformance` (present)

## License

Apache-2.0. Documentation and schemas are intended to be contributed under
CC-BY-4.0 when the profile moves to a neutral home.
