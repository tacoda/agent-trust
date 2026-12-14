# Agent Trust

**Verifiable authority, delegation, and dynamic trust for autonomous agents.**

Agent Trust is a proposed open standard for the trust decision an autonomous
agent faces at an action boundary. It consumes identity credentials from an
identity provider; it does not replace the identity provider. It defines the
signed authority objects, the current-state rules, the delegation grammar, the
verification order, and the conformance vectors that let independent
implementations agree on whether to trust an action now.

Status: public draft `agent-trust/v0.1`. This repository contains the specification,
JSON schemas, conformance fixtures, and a Python reference implementation. It is
not production software. It is intended for review by the
[AAIF Identity & Trust working group](https://aaif.io).

Agent Trust is not yet an AAIF project and does not claim AAIF affiliation. The
proposal, Sandbox thesis, and submission draft are in [`docs/aaif/`](docs/aaif/README.md).

## The problem

An autonomous agent crosses organization, runtime, model, and tool boundaries.
At each boundary it must answer four questions without asking the agent to
describe itself:

1. **Who is this agent?** Which principal is accountable, which account owns it,
   and which definition and instance are running? An identity provider answers
   this part.
2. **What may it do now?** Which actions, resources, budgets, and targets are
   currently allowed?
3. **Who authorized that?** Which signed grant, delegation chain, and account
   ceiling produced the authority?
4. **Why should this verifier believe it?** Which signature, snapshot version,
   attestation, object state, and receipt support the claim?

Identity providers answer the first question. Agent Trust makes the remaining
three decidable at the action boundary.

Most agent systems answer all four with a static API key, a capability string, or
the agent's own description. Those answers collapse identity, authority, and
evidence into one mutable value. They cannot express delegation, revocation,
cross-domain trust, or a defensible audit trail.

Agent Trust separates them:

| Object | Question | Signed by | Mutable? |
|---|---|---|---|
| Credential | Who holds this key? | Authority | No |
| Grant | What was delegated? | Authority | No |
| Registry snapshot | Who owns what, and what is true now? | Registry | Yes, versioned |
| Proof | Is the agent present for this action? | Agent instance key | No |
| Attestation | What is actually running? | Launcher, platform, or hardware | No |
| Object state | Is the target still active? | Connector | Yes, short-lived |
| Definition publisher | Which publisher approved this definition digest? | Publisher | No |
| Receipt | What did the gate decide, and why? | Gate | No |

The central rule is: **a signature proves origin, not current truth.** A
credential is immutable. A registry is mutable and signs versioned snapshots.
A gate re-derives current state at the action boundary and records a receipt.

## What Agent Trust defines

- **Canonical bytes.** Agent Trust Canonical JSON (AT-CJ) and a signed envelope with
  a payload type and a key id.
- **Post-quantum signatures.** ML-DSA-65 (default) and ML-DSA-87 (high
  assurance). No other signature algorithm is supported. No RSA, no hybrid, no
  keyset envelopes.
- **Five layers.** Principal, account, definition, instance, and grant.
- **Two source contracts.** Immutable credentials from an authority; mutable
  signed snapshots from a registry.
- **Publisher-bound definitions.** A publisher signs the definition id and
  digest; the authority and gate verify it before trusting the definition.
- **Delegation.** A capability scope grammar with decidable coverage, subset,
  and attenuation rules; parent chains with expiry, depth, budget, and
  `delegable_to` bindings; cascade revocation.
- **A gate.** An ordered, fail-closed verification sequence that binds the
  credential, proof, snapshot, attestation, delegation chain, object state, and
  policy decision to one action.
- **Evidence.** Signed allow and deny receipts, an append-only hash chain,
  signed checkpoints, verification, and export.
- **Hardware-rooted attestation.** Vendor-signed quotes bind the definition,
  instance, and proof nonce to a pinned vendor root.
- **Custody and transport adapters.** Encrypted local key files, `KeyCustody`
  with in-memory and command-backed adapters, and a TLS/mTLS registry adapter.
- **Trust-anchor rotation.** Signed anchor sets mark active, expiring, revoked,
  and successor keys; a verifier builds a new trust store at a chosen time.
- **Conformance.** Fixed bytes and expected verdicts, including ML-DSA policy,
  publisher, and hardware-quote cases.

## AAIF Identity & Trust fit

The AAIF Identity & Trust working group describes its work as:

> Defining portable identity and dynamic trust for autonomous agents —
> delegation protocols, cross-domain identity, and how permissions flow across
> agent-to-agent interactions.

Agent Trust is designed for that scope.

| WG priority | Agent Trust mechanism |
|---|---|
| Portable identity (input) | Consume a signed credential that binds a process key to a principal, account, definition, and instance. Agent Trust does not issue the identity; it binds that identity to delegated authority and current trust. |
| Dynamic trust | A registry signs versioned snapshots with freshness, rollback, and equivocation rules. The gate re-derives current state at action time instead of trusting a cached allow. |
| Delegation protocols | Signed grants have a capability scope, attenuation rules, parent chains, depth and budget limits, expiry, and cascade revocation. A child cannot exceed its parent. |
| Cross-domain identity | Registries are organization-specific. Verifiers pin trust anchors for foreign issuers, registries, gates, attestation roots, and connectors. No global registry is required. |
| Permissions flow across agent-to-agent interactions | A gate sits at each action boundary. The agent proves possession; the gate resolves the registry, verifies attestation and object state, calls policy, and emits a signed receipt. The next agent or tool can verify the receipt without re-running the agent. |

### Relationship to AAIF projects

Agent Trust is a layer, not another protocol. It supplies signed authority and
trust objects that AAIF projects can carry or enforce. Identity credentials are
an input, not the product.

| AAIF project | How Agent Trust fits |
|---|---|
| Model Context Protocol (MCP) | Bind a tool call to an agent credential, proof, grant, and receipt. MCP carries the call; Agent Trust answers who is calling and whether the call is authorized. |
| Agent2Agent (A2A) | A delegating agent sends a signed grant and its credential chain. The receiving agent verifies the chain at its own gate instead of trusting an asserted caller identity. |
| Agent Skills | A skill declares required actions and resources. The grant and gate enforce them. The definition digest binds the skill bundle that is actually running. |
| AGENTS.md | Project instructions describe behavior. Agent Trust binds the definition that carries those instructions to a signed digest; it does not treat prose as authority. |
| Open Responses | Model responses are output. Agent Trust binds the model definition and runtime instance; it does not validate response content. |
| OpenEnv | Environment actions can be gated with the same credential, proof, grant, and receipt chain. |
| OpenSandbox | A sandbox is an enforcement point. Agent Trust supplies the authority and trust context; the sandbox supplies isolation. |
| Agent Router | A router can route on verified claims (principal, account, definition, assurance) instead of self-asserted labels. |
| agentgateway | A gateway can call the same gate contract, emit receipts, and enforce object state at the network edge. |
| Goose | An agent runtime can use the Agent Trust sidecar for key custody and proofs and place the gate at tool boundaries. |

Agent Trust is **not** a certificate authority, an identity provider, an agent
gateway, a transport protocol, a model API, a sandbox, a policy engine, or a
discovery service. It defines the signed object model and the verification
contract that those components use.

See [`docs/aaif/proposal.md`](docs/aaif/proposal.md) for the full proposal.

## Five layers

| Layer | Identity | Question answered |
|---|---|---|
| Principal | `principal:ian@acme` | Who is accountable? |
| Account | `account:deploy-bot@acme` | Which durable agent account is acting? |
| Definition | `definition:deploy-bot@1` | Which model, prompt, tools, and harness? |
| Instance | `instance:run-01` | Which running process holds this key? |
| Grant | `grant:...` | What authority was delegated, by whom, and until when? |

A credential binds the instance key to the principal, account, definition, and
grant at a point in time. A registry snapshot records the mutable facts about
all five layers. A gate joins them, re-derives current state, and decides whether
the authority is trustworthy for one action now.

## Trust model

There are two source contracts, and they must not be collapsed.

| Source | Object | Signer | Freshness |
|---|---|---|---|
| Authority | Credential, grant | Issuer key | Time window in the object |
| Registry | Snapshot, entity records | Registry key | `max_age`, `max_ttl`, version, root |
| Attestation | Launch or platform evidence | Attestation key | Time window and definition digest |
| Connector | Object state | Connector key | Short TTL, object binding |
| Gate | Receipt | Gate key | Time window; append-only log |

A certificate authority cannot be the mutable directory. Its signed fields are
immutable by design. Revoke-and-reissue is correct CA behavior; it is not a
directory.

## Registry transport

The registry can run over a local Unix socket or a TLS network listener. The TLS
listener uses TLS 1.2 or later, a pinned CA on the client, and optional client
certificates.

```bash
# TLS server
agent-trust registry serve \
  --host 0.0.0.0 --port 8443 \
  --tls-cert server.pem --tls-key server.key \
  --tls-ca ca.pem --tls-require-client-cert

# TLS client
agent-trust --registry-url https://registry.example:8443 \
  --registry-ca ca.pem \
  --registry-cert client.pem --registry-key client.key \
  registry snapshot
```

The local Unix socket is mode `0600` and intended for one local user. Do not
expose it to a container network or a proxy.

## Gate verification

The gate answers one question: allow or deny this action now, with evidence. It
fails closed and emits a receipt for both outcomes.

1. Credential signature and time window.
2. Credential model and trust anchor.
3. Proof of possession and binding to the action, resource, input hash, and
   credential.
4. Proof nonce replay, using state that survives a restart.
5. Signed registry snapshot signature, freshness, version, rollback, and
   equivocation.
6. Snapshot integrity and inclusion proof.
7. Principal, account, definition, instance, and grant bindings.
8. Attestation strength and attestation evidence.
9. Delegation chain and attenuation.
10. Effective scope: signed grant ∩ registry grant ∩ account ceiling.
11. Object state, when policy requires it.
12. Policy decision.
13. Signed receipt and evidence append.

The verifier runs outside the agent's write scope. That is a deployment
property; the profile states it because no signature can prove where the
verifier runs.

## Delegation

A grant carries a signed scope:

```json
{
  "capabilities": [
    {"action": "github.issue.read", "resource": "repo:acme/**"}
  ],
  "constraints": {"tokens": 1000}
}
```

- Actions are hierarchical, dot-separated names.
- Resources are URI-shaped with single-level `*` and multi-level `**`.
- A wildcard action requires a wildcard resource at the same or higher level.
- A child scope must be a subset of its parent. Attenuation is decidable.
- A chain checks parent link, expiry, depth, budget, `delegable_to`, and
  minimum registry version on every action.
- A revoked, suspended, expired, or narrowed parent invalidates the child
  without a second revocation call.

## Evidence

Every decision produces a signed receipt with the credential hash, action,
resource, input hash, registry version and root, decision, reason, and
timestamp. Receipts are appended to an append-only hash chain. An auditor can
verify individual receipts, verify the chain, and export a self-contained
bundle. Trust anchors stay with the auditor; the bundle does not ship them.

```bash
agent-trust evidence checkpoint --anchor-file checkpoints.jsonl
agent-trust evidence verify --anchor-file checkpoints.jsonl
agent-trust evidence export --anchor-file checkpoints.jsonl --output bundle.json
```

The signed checkpoint lets an auditor detect a truncated local log. The anchor
file or an external anchor must be outside the gate's writable database.

## Security posture

- **Signatures.** ML-DSA-65/87 only. No RSA, hybrid, or keyset envelopes.
- **Gate state.** Nonces and last-seen snapshot versions/roots persist across
  restarts. An in-memory replay cache is not sufficient.
- **Strict defaults.** The reference CLI requires a signed grant, attestation
  evidence, an issuer binding, a registry binding, and a definition publisher
  signature at the gate. The publisher key is pinned in the local state.
- **Key custody.** Keys are `0600` files by default and can be encrypted with
  `agent-trust-key.v1` (scrypt + AES-256-GCM). The `KeyCustody` interface accepts
  HSM, KMS, and keychain adapters. The agent sidecar never exports its private
  key.
- **Transport.** The local Unix socket is `0600`. A TLS/mTLS registry adapter is
  available for network deployment with a pinned CA and optional client
  certificates.
- **Evidence anchoring.** Evidence checkpoints are signed and can be verified
  against the local chain; production should publish them to an external anchor.
- **Input ownership.** `PolicyEnforcementPoint` computes the input hash from the
  real bytes, not from an agent-supplied value.
- **Hardware quotes.** Vendor-signed quotes can be verified against a pinned
  vendor root and bound to the definition, instance, and proof nonce.
- **Audit.** The full threat model, signed-object inventory, findings, and
  residual risks are in [`docs/security-audit.md`](docs/security-audit.md).

## Implementations and adoption

An implementation conforms when it passes the published fixtures and produces the
expected verdicts. See [`docs/adoption.md`](docs/adoption.md) for the conformance,
pilot, and production adoption path, and [`ADOPTERS.md`](ADOPTERS.md) for the
current list. As of 2026-12-14, no independent implementation or production
adopter is recorded yet. The project is seeking reviewers and implementers.

## Project governance and roadmap

- [Governance](GOVERNANCE.md) and [maintainers](OWNERS.md)
- [Roadmap](ROADMAP.md)
- [Contributing](CONTRIBUTING.md), [specification change process](spec/CONTRIBUTING.md),
  and [Code of Conduct](CODE_OF_CONDUCT.md)
- [Release process](RELEASING.md) and [changelog](CHANGELOG.md)
- [Adoption guide](docs/adoption.md) and [implementations/adopters](ADOPTERS.md)
- [External dependencies and licenses](docs/dependencies.md)
- [AAIF proposal](docs/aaif/proposal.md), [Sandbox thesis](docs/aaif/sandbox-thesis.md),
  and [submission draft](docs/aaif/submission.md)

## Quickstart

```bash
uv sync
uv run pytest
uv run agent-trust-conformance run
uv run agent-trust demo
uv run agent-trust demo --crypto-mode ml-dsa-87
```

`agent-trust demo` runs the full local loop in a temporary directory and prints a
JSON report. `agent-trust-conformance run` executes the ML-DSA envelope, payload, publisher,
and hardware-quote vectors.

## Key generation and client experience

ML-DSA key generation is fast. On the reference machine (Apple Silicon,
`cryptography 51.0.1`, CPython 3.11), 500 iterations give:

| Operation | Median | p95 |
|---|---:|---:|
| ML-DSA-65 key generation | 0.067 ms | 0.074 ms |
| ML-DSA-87 key generation | 0.088 ms | 0.094 ms |
| ML-DSA-65 sign | 0.192 ms | 0.529 ms |
| ML-DSA-65 verify | 0.063 ms | 0.066 ms |
| ML-DSA-87 sign | 0.223 ms | 0.578 ms |
| ML-DSA-87 verify | 0.096 ms | 0.102 ms |

The numbers are order-of-magnitude guidance, not a service-level guarantee.
They depend on the CPU, the provider, and the process overhead. On a smaller
container or a busy host, expect a few times these values. Inside an HSM or
KMS, the network or device call dominates.

What this means in practice:

- **One-time operator setup.** `agent-trust init` creates the authority, registry,
  gate, agent, publisher, attestation, and connector keys, writes `config.json`,
  and creates the registry database. The command takes about **0.5 s** wall
  time, almost all of it Python and `uv` startup; the seven key generations
  together are under **1 ms**. There is no interactive step and no network call.
- **Agent startup.** An agent instance key generated at process start adds
  **under 0.1 ms** to startup. The private key stays in the sidecar or key
  store; the public key travels in the credential.
- **Per action.** A proof signature costs about **0.2 ms**. A gate verifies the
  credential, proof, snapshot, grant, attestation, and receipt signatures in the
  **low milliseconds**, plus registry and policy work. A cached snapshot avoids
  a registry round trip. Network latency, not ML-DSA math, is the dominant cost.
- **Relying party.** The first interaction needs pinned trust anchors and a
  snapshot. Later checks use the local trust store and persistent gate state.
  The client sees a normal JSON request/response, not a key ceremony.
- **Payload size.** ML-DSA public keys are about 2.6 KB (65) and 3.5 KB (87).
  A signed envelope is about 3.4 KB (65) and 4.7 KB (87). This is the main
  visible cost: larger credential, proof, snapshot, and receipt bodies. Plan
  transport limits and avoid resending proofs. The secret seed encoding is still
  small (about 61 bytes of text).
- **No RSA-style delay.** There is no multi-second RSA key generation, and no
  hybrid or keyset envelope. ML-DSA key generation is effectively instant.
- **HSM and KMS.** Production keys should be generated inside the HSM, KMS, or
  keychain, not in the agent process. Provisioning is a one-time operational
  step; signing and verification then add the device or network call.
- **Local key encryption.** Set `AGENT_TRUST_KEY_PASSPHRASE` or
  `AGENT_TRUST_KEY_PASSPHRASE_FILE` to encrypt local key files with scrypt and
  AES-256-GCM. Without a passphrase, key files are plaintext with mode `0600`.
- **Signing is randomized.** ML-DSA signatures are not deterministic. Do not
  cache a signature and expect the same bytes. Replay protection is the proof
  nonce and the gate's persistent nonce store.

## Repository layout

```text
spec/                         Normative profile, schemas, vectors, fixtures
src/agent_trust/
  core/                       AT-CJ, ML-DSA crypto, models, scope, Merkle
  registry/                   SQLite directory, events, signed snapshots
  authority/                  Credential and grant issuance
  agent/                      Instance key custody, credential cache, proofs
  gate/                       Ordered verification, decisions, receipts
  evidence/                   Append-only receipts, hash chain, export
  attest/                     Definition measurement and launch evidence
  connect/                    Signed object-state statements
  cli/                        Operator CLI and end-to-end demo
  conformance/                Fixture runner and CLI
tests/                        Unit, property, contract, conformance, integration
docs/                         Architecture, AAIF proposal, security audit, adoption
scripts/                      Fixture generators
GOVERNANCE.md                 Decision process, roles, and maintainer path
OWNERS.md                     Current and emeritus maintainers and committers
ROADMAP.md                    Next 6 to 12 months and AAIF milestones
```

This is one Python distribution (`agent-trust`) with internal modules. The
runtime trust boundaries remain separate modules; they are not separate
distributions or products.

## Read next

- [Specification overview](spec/README.md)
- [Canonical JSON](spec/01-canonical-json.md)
- [Envelope and ML-DSA](spec/02-envelope.md)
- [Scope grammar](spec/03-scope.md)
- [Signed snapshots](spec/04-snapshots.md)
- [Verification order and deny codes](spec/05-verification.md)
- [Conformance suite](spec/06-conformance.md)
- [Architecture](docs/architecture.md)
- [Workflows](docs/workflows.md)
- [AAIF proposal](docs/aaif/proposal.md)
- [AAIF Sandbox thesis](docs/aaif/sandbox-thesis.md)
- [Security audit](docs/security-audit.md)
- [Governance](GOVERNANCE.md), [roadmap](ROADMAP.md), and [contributing](CONTRIBUTING.md)
- [Adoption guide](docs/adoption.md) and [implementations/adopters](ADOPTERS.md)

## Naming

- Standard and project: **Agent Trust**
- Profile version: `agent-trust/v0.1`
- Python import package: `agent_trust`
- PyPI distribution: `agent-trust`
- CLI: `agent-trust`, `agent-trust-conformance`
- Website: <https://tacoda.github.io/agent-trust/>

## License

Apache-2.0 for code. Documentation and schemas are intended to be contributed
under CC-BY-4.0 when the profile moves to a neutral home.
