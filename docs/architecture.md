# Architecture

Signet is a suite of small products with one wire contract. Each product answers
one question, holds one key, and can be replaced by another implementation of the
same contract. Products do not import each other. They compose over signed JSON.

This document is the orientation map. The normative contract is in `spec/`.

## The problem

The problem is delegated authority for untrusted, recursive, ephemeral actors,
with evidence a third party can verify.

Identity is the prerequisite. Authorization is the decision. The registry is the
source of truth. The gate is the enforcement. The evidence is the receipt.

Two axes matter:

- **Actor vs object.** Who is acting, and what is the target's current state.
- **Credential vs registry.** Immutable signed claims, and mutable directory
  facts.

A certificate authority covers the actor's key. It cannot cover mutable
ownership, scope drift, or object state. That is the category error the profile
is designed to avoid.

## Seven concerns

| # | Concern | Owner |
|---|---|---|
| 1 | Actor identity | Authority and launcher |
| 2 | Accountability | Directory and authority |
| 3 | Authorization | Policy decision point and gate |
| 4 | Provenance | Gate and evidence log |
| 5 | Current state | Authority, directory, gate, object-state broker |
| 6 | Delegation | Authority and gate |
| 7 | Verifier position | Deployment and trust anchors |

## Five identity layers

| Layer | Answers | Lifetime | Issued by |
|---|---|---|---|
| Principal | Who is accountable? | Long | Organization IdP |
| Account | Which agent is this? | Long | Control plane or registry |
| Definition | What is running? | Versioned | Author or publisher |
| Instance | Which process, right now? | Minutes | Launcher or authority |
| Grant | What may it do? | Short | Authority |

The first four are identity. The fifth is authority. Keep them separate even
when they travel together.

## Products

| Product | Question | Must not |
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

## Product map

```text
                    +----------------------+
                    |     Signet Spec      |
                    |  schemas, fixtures   |
                    +----------+-----------+
                               |
                    +----------v-----------+
                    |     Signet Core      |
                    |  SCJ, crypto, scope  |
                    |  models, verification|
                    +----------+-----------+
                               |
       +---------+---------+---+-----+----------+
       |         |         |         |          |
  +----v---+ +---v----+ +--v-----+ +-v------+ +-v--------+
  |Registry| |Authority| | Agent  | |  Gate  | | Evidence |
  +--------+ +----+----+ +--------+ +---+----+ +----------+
                  |                    |
            +-----v-----+        +-----v-----+
            | external  |        | policy /  |
            | CA or KMS |        | object    |
            +-----------+        +-----------+
```

## Key separation

| Key | Holder | Signs | Must not sign |
|---|---|---|---|
| Registry key | Registry | Snapshots, events | Credentials, grants, receipts |
| Authority key | Authority signer | Credentials, grants | Snapshots, receipts |
| Instance key | Agent sidecar | Proofs | Credentials, grants, snapshots |
| Gate key | Gate | Receipts | Credentials, snapshots |
| Attest key | Attest adapter | Evidence | Credentials, receipts |
| Connect key | Connect connector | Object-state statements | Credentials, receipts |

One process may host several products in development. Production mode rejects a
shared key and a shared write scope.

## Trust positions

- The registry holds mutable facts. It is trusted by the gate, authority, and
  CLI.
- The authority holds the issuer key. It is trusted by the agent and gate.
- The agent holds the instance key. It is trusted by the gate for proofs.
- The gate holds trust anchors and the receipt key. It is trusted by policy
  enforcement points.
- Evidence holds the receipt chain. It is trusted by auditors.
- Attest measures the launch. It is trusted by the authority for a stated
  strength.
- Connect holds target credentials. It is trusted by the gate for object state.

## The end-to-end property

The suite is complete for one action when all of these are true:

1. A principal exists in the registry.
2. An account is bound to that principal.
3. A definition revision is published and has a digest.
4. A grant covers the action and is active.
5. An instance key is held by the agent sidecar and attested.
6. A credential binds the key, definition, instance, and grant.
7. A proof binds the action, resource, and input.
8. The gate verifies all of it against a fresh signed snapshot.
9. The target object state is clean, or the action does not require it.
10. A signed receipt records the decision and the evidence used.
11. A third party can verify the receipt without trusting the operator.

If any item is missing, the flow is not end-to-end.

## Adoption paths

| Adopt | You get | You still need |
|---|---|---|
| Registry only | A signed, versioned directory | Credentials and enforcement |
| Gate only | A fail-closed verifier | An issuer and a directory |
| Authority + Agent | Short-lived identity and proofs | A gate and a directory |
| Registry + Authority + Gate | The identity and authorization loop | Evidence and connectors for production |
| Full suite | End-to-end identity, authority, enforcement, evidence | Policy engine and launcher |

## What is deliberately not a product

- A general policy engine. Adopt OPA, Cedar, or the host's governance layer.
- A certificate authority. Use FIPSign, step-ca, SPIRE, or a KMS.
- A general launcher. Use Open Refinery, Bastion, Kubernetes, or the host.
- A global authority registry. Authority data is organization-specific.
- A model-alignment or prompt-injection detector. Identity binds the definition,
  not the output.
- A human identity provider. The principal comes from the organization's IdP.

## Where this repository is now

Phase 3 is complete. The profile, core, conformance suite, registry, authority,
agent sidecar, gate, evidence log, attestation adapters, object-state
connectors, CLI, and the Unix-socket registry adapter are present. Open Refinery
integration is next.

See `README.md` for the local loop, `docs/phase-1.md`, `docs/phase-2.md`, and
`docs/phase-3.md` for the phase reports, and
`agent-registries/docs/13-suite-roadmap.md` for the full roadmap.
