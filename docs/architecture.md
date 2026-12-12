# Architecture

Agent Trust is a standard for verifiable authority, delegation, and dynamic
trust. Identity is an input from an identity provider; the standard makes the
trust decision at the action boundary. This document is the orientation map for
the standard and the reference implementation. The normative contract is in [`spec/`](../spec/README.md). The
important workflows are in [`workflows.md`](workflows.md).

## The problem

An autonomous agent is an untrusted, recursive, ephemeral actor. It crosses
organization, runtime, model, and tool boundaries. At each boundary, the
receiving side must decide whether one action is authorized *now*, and it must
be able to prove that decision later.

Four questions must be answered together:

1. **Actor identity.** Which principal is accountable, which account owns the
   agent, which definition and instance are running? An identity provider
   answers this part; Agent Trust consumes it.
2. **Authority.** What was delegated, by whom, with what scope, budget, expiry,
   depth, and targets?
3. **Current state.** Is the account, definition, instance, grant, and target
   object still active at this moment?
4. **Evidence.** What did the verifier decide, with which registry version and
   root, and can a third party verify it?

Agent Trust separates the answers into signed objects with different lifetimes
and different signers. It does not issue the identity; it binds that identity to
delegated authority and current trust.

## Conceptual layers

```mermaid
flowchart LR
  subgraph Identity["Identity input"]
    P["Principal"]
    A["Account"]
    D["Definition"]
    I["Instance"]
  end

  subgraph Authority["Authority"]
    AU["Authority issuer"]
    C["Credential"]
    G["Grant"]
  end

  subgraph Registry["Registry"]
    R["Registry"]
    S["Signed snapshot"]
  end

  subgraph Boundary["Action boundary"]
    AG["Agent sidecar"]
    PR["Proof"]
    GT["Gate"]
    OS["Object-state connector"]
    PDP["Policy decision point"]
  end

  subgraph Evidence["Evidence"]
    RC["Signed receipt"]
    EL["Append-only log"]
    CP["Signed checkpoint"]
    AN["External anchor"]
  end

  P --> A --> D --> I
  I --> AG
  AU --> C
  AU --> G
  AU -. reads .-> S
  R --> S
  G --> R
  AG --> PR --> GT
  C --> GT
  G --> GT
  S --> GT
  GT -. asks .-> OS
  GT -. asks .-> PDP
  GT --> RC --> EL --> CP --> AN
```

The credential is immutable and time-bounded. The registry is mutable and
versioned. The gate joins them at the action boundary and fails closed.

## Two source contracts

| Source | Signs | Lifetime | Verifier position |
|---|---|---|---|
| Authority | Credentials, grants | Short, fixed window | Pinned issuer key |
| Registry | Snapshots, entity records | Versioned, `max_age`, `max_ttl` | Pinned registry key |
| Attestation | Launch or platform evidence | Short, definition-bound | Pinned attestation root |
| Connector | Object-state statements | Very short | Pinned connector key |
| Gate | Receipts | Fixed window | Pinned gate key |
| Anchor root | Trust-anchor sets | Signed rotation metadata | `not_before`, `not_after`, successor, revoked |

A certificate authority cannot be the mutable directory. Its signed fields are
immutable by design. Revoke-and-reissue is correct CA behavior; it is not a
directory. The registry must not issue credentials.

## Five layers

| Layer | Answers | Lifetime | Issued by |
|---|---|---|---|
| Principal | Who is accountable? | Long | Organization IdP |
| Account | Which durable agent is this? | Long | Control plane or registry |
| Definition | Which model, prompt, tools, harness? | Versioned | Author or publisher |
| Instance | Which process, right now? | Minutes | Launcher or authority |
| Grant | What may it do? | Short | Authority |

The first four are identity. The fifth is authority. Keep them separate even
when they travel together.

## Component responsibilities

| Component | Question | Must not |
|---|---|---|
| **Core** | What primitives does every implementation need? | Perform I/O or make trust decisions |
| **Registry** | Who owns what, and what is true now? | Issue credentials or decide actions |
| **Authority** | Who holds this key, and what may it do now? | Own mutable scope, enforce, or run a CA |
| **Agent** | Does this process hold the key? | Decide policy or export the key |
| **Gate** | Allow or deny this action now, with evidence? | Issue credentials, own the directory, or store evidence long-term |
| **Evidence** | What happened, and can a third party verify it? | Make allow/deny decisions |
| **Attest** | What definition and environment actually started? | Issue credentials or set the required strength |
| **Connect** | What is the target's current state? | Assert actor identity or decide policy |
| **CLI** | Can an operator inspect and change state? | Hide a decision in a convenience command |
| **Spec + conformance** | What are the bytes and verdicts? | Run in production |

## One distribution, separate modules

The reference implementation is one Python distribution, `agent-trust`, with
internal modules under `src/agent_trust/`. This is a packaging choice, not a trust
claim.

- A runtime boundary is a process, a key, and a contract. It is not a separate
  distribution.
- The modules keep dependency direction: `core` is pure; the runtime modules
  depend on `core`; the CLI composes them.
- The contract test enforces that runtime components do not import each other.
- Splitting a module into a separate distribution later is a packaging change,
  not a protocol change.

A fragmented product suite would make the standard look like a vendor bundle.
Agent Trust is a standard first; the reference implementation is a test aid.

## Key separation

| Key | Holder | Signs | Must not sign |
|---|---|---|---|
| Registry key | Registry | Snapshots, events | Credentials, grants, receipts |
| Publisher key | Definition publisher | Definition id and digest | Credentials, snapshots, receipts |
| Authority key | Authority signer | Credentials, grants | Snapshots, receipts |
| Instance key | Agent sidecar | Proofs | Credentials, grants, snapshots |
| Gate key | Gate | Receipts | Credentials, snapshots |
| Attestation key | Attestation adapter or root | Evidence | Credentials, receipts |
| Connector key | Connector | Object-state statements | Credentials, receipts |
| Vendor root | Platform or hardware vendor | Hardware quotes | Credentials, grants, receipts |

One process may host several modules in development. Production mode rejects a
shared key and a shared write scope.

## Trust positions

- The registry holds mutable facts. It is trusted by the gate, authority, and
  CLI for the facts it signs.
- The authority holds the issuer key. It is trusted by the agent and gate for
  the credentials and grants it signs.
- The agent holds the instance key. It is trusted by the gate only for proofs.
- The gate holds trust anchors, the receipt key, and replay state. It is trusted
  by the policy enforcement point.
- Evidence holds receipts, not keys. It verifies the gate signature on append.
- The verifier runs outside the agent's write scope. That is a deployment
  property, not a file format.

```mermaid
sequenceDiagram
  autonumber
  participant Agent
  participant Gate
  participant Registry
  participant Connector
  participant PDP
  participant Evidence

  Agent->>Gate: credential, grant, proof, request
  Gate->>Gate: verify credential, proof, and nonce
  Gate->>Registry: snapshot(now, min_version)
  Registry-->>Gate: signed snapshot
  Gate->>Gate: verify snapshot, bindings, publisher, delegation, scope
  opt object state required
    Gate->>Connector: check(object_ref)
    Connector-->>Gate: signed object state
    Gate->>Gate: verify object state
  end
  Gate->>PDP: policy context and verified claims
  PDP-->>Gate: allow or deny
  Gate->>Evidence: append signed receipt
  Gate-->>Agent: decision and receipt
```

Any failed check is a deny. A missing dependency, connector, or receipt sink is a
deny, not a bypass.

## Verification order

The gate runs a fixed order and fails closed:

1. credential signature and time window;
2. credential issuer binding;
3. proof of possession and binding to the action, resource, input hash, and
   credential;
4. proof nonce replay, using persistent state;
5. snapshot signature, freshness, version, rollback, and equivocation;
6. snapshot integrity and inclusion proof;
7. principal, account, definition, instance, and grant bindings, plus the
   definition publisher signature when policy requires it;
8. attestation strength and evidence;
9. delegation chain and attenuation;
10. effective scope;
11. object state, when required;
12. policy;
13. receipt and evidence append.

The order matters. A later check must not rescue an earlier failure. A missing
dependency, receipt sink, or connector is a denial.

## Cross-domain flow

```text
Domain A                                      Domain B
--------                                      --------
authority A signs credential A
authority A signs grant A -> B
agent A signs proof A
        |
        |  A2A / MCP / gateway message
        v
                                      gate B pins A's issuer and registry keys
                                      gate B verifies credential, proof, grant
                                      gate B resolves B's account and policy
                                      gate B verifies object state
                                      gate B emits receipt
        <-------------------------------------+
```

The receiving domain does not need a global enrollment authority. It needs a
local pin for each foreign anchor and a policy for the foreign domain. The
receipt records the registry version and root that the decision used.

## Reference implementation

| Module | Role |
|---|---|
| `agent_trust.core` | AT-CJ, ML-DSA crypto, models, publisher signatures, scope, Merkle, verification |
| `agent_trust.registry` | SQLite directory, events, signed snapshots, Unix socket |
| `agent_trust.authority` | Credential and grant issuance |
| `agent_trust.agent` | Instance key custody, credential cache, proofs |
| `agent_trust.gate` | Ordered verification, decisions, receipts, persistent state |
| `agent_trust.evidence` | Append-only receipts, hash chain, export |
| `agent_trust.attest` | Definition measurement and signed evidence |
| `agent_trust.connect` | Signed object-state statements |
| `agent_trust.cli` | Operator CLI and local demo |
| `agent_trust.conformance` | Fixture runner and CLI |

The demo composes all modules in one process for local testing. That is not a
production topology. Production separates the authority, registry, gate, agent,
and evidence store by process and key custody.

## Non-goals

- A global agent registry or discovery service.
- A certificate authority or public key infrastructure.
- A transport protocol or gateway.
- A model API or prompt format.
- A sandbox or runtime isolation mechanism.
- A general policy engine.
- A content safety or prompt-injection classifier.
- A human identity provider.
- A hosted product.

## Security boundaries

- **Signature boundary.** ML-DSA-65/87 only. No algorithm downgrade.
- **Freshness boundary.** A snapshot older than `max_age`, a version below the
  caller's minimum, a rollback, or an equivocation is a denial.
- **Replay boundary.** Proof nonces and last-seen snapshot state persist across
  restarts.
- **Authority boundary.** The gate requires a signed grant and an issuer binding;
  a registry record alone is not sufficient.
- **Publisher boundary.** The gate verifies a publisher signature over the
  definition id and digest; a registry record alone is not sufficient when the
  deployment requires publisher accountability.
- **Attestation boundary.** Evidence must bind the definition digest, instance,
  and strength. A missing or mismatched evidence is a denial. A hardware quote
  must verify against a pinned vendor root and bind the proof nonce.
- **Target boundary.** Object state is a signed, short-lived statement. An
  outage is a denial.
- **Evidence boundary.** Receipts are signed and chained; checkpoints are signed
  and can be published to an external anchor. Trust anchors stay with the
  auditor.
- **Input boundary.** The policy enforcement point computes the action, resource,
  and input hash from real bytes outside the agent's write scope.
- **Key custody boundary.** Keys are encrypted local files or held in an HSM,
  KMS, keychain, or separate process. The agent key is never exported.
- **Transport boundary.** Network transport uses the TLS/mTLS adapter with a
  pinned CA. The local Unix socket remains `0600` and local-only.

See [`security-audit.md`](security-audit.md) for the threat model and residual
risks.
