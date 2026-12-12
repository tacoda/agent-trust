# Workflows

These diagrams show the important Agent Trust flows. They are explanatory, not
normative. The normative contract is in [`../spec/`](../spec/README.md).

## Credential issuance

```mermaid
sequenceDiagram
  autonumber
  participant Op as Operator
  participant Reg as Registry
  participant Auth as Authority
  participant Agent as Agent sidecar

  Op->>Reg: register principal, account, definition, instance
  Op->>Reg: publish definition with publisher signature
  Reg-->>Op: signed entity records
  Op->>Auth: issue grant and credential
  Auth->>Reg: snapshot(now)
  Reg-->>Auth: signed snapshot
  Auth->>Auth: verify publisher, attestation, bindings, and scope
  Auth-->>Op: signed grant and credential
  Op->>Agent: load credential
```

The authority reads one fresh snapshot. It does not own mutable scope and does
not issue the identity.

## Delegation and cascade revocation

```mermaid
flowchart LR
  Ceiling["Account scope ceiling"] --> Parent["Parent grant"]
  Parent -->|"scope subset, depth, budget, delegable_to"| Child["Child grant"]
  Child -->|"scope subset, depth, budget, delegable_to"| Grand["Grandchild grant"]

  Parent -.->|"revoke, suspend, expire, or narrow"| Child
  Child -.->|"invalid by derivation"| Grand
```

A revoked, suspended, expired, or narrowed parent invalidates the child on the
next action. No fan-out revocation call is required.

## Gate verification

```mermaid
sequenceDiagram
  autonumber
  participant Agent
  participant Gate
  participant Reg as Registry
  participant Conn as Connector
  participant PDP
  participant Ev as Evidence

  Agent->>Gate: credential, grant, proof, request
  Gate->>Gate: verify credential, proof, and nonce
  Gate->>Reg: snapshot(now, min_version)
  Reg-->>Gate: signed snapshot
  Gate->>Gate: verify snapshot, bindings, publisher, delegation, and scope
  opt object state required
    Gate->>Conn: check(object_ref)
    Conn-->>Gate: signed object state
    Gate->>Gate: verify object state
  end
  Gate->>PDP: policy context and claims
  PDP-->>Gate: allow or deny
  Gate->>Ev: append signed receipt
  Gate-->>Agent: decision and receipt
```

Any failed check is a deny. A missing dependency, connector, or receipt sink is
a deny, not a bypass.

## Cross-domain trust

```mermaid
sequenceDiagram
  autonumber
  participant A as Agent A
  participant RA as Registry A
  participant B as Gate B
  participant RB as Registry B

  A->>RA: snapshot(now)
  RA-->>A: credential and grant
  A->>B: credential, grant, proof, attestation
  B->>RB: snapshot(now)
  RB-->>B: signed snapshot
  B->>B: pin A issuer, registry, and publisher keys
  B->>B: verify chain, scope, and local policy
  B-->>A: allow or deny, with signed receipt
```

There is no global identity authority. The receiving domain pins the anchors it
accepts and records the trust decision in a receipt.

## Publisher-signed definition

```mermaid
flowchart LR
  Pub["Publisher"] -->|"sign definition id and digest"| Def["Definition record"]
  Def --> Reg["Registry snapshot"]
  Reg --> Auth["Authority"]
  Reg --> Gate["Gate"]
  Auth -->|"verify publisher signature"| Gate
```

The registry operator cannot silently substitute a definition without breaking
the publisher signature. The CLI requires this check; a library deployment can
opt in with `require_publisher_signature` and a pinned publisher store.

## Hardware attestation

```mermaid
sequenceDiagram
  autonumber
  participant Agent
  participant Vendor as Vendor root
  participant Gate

  Agent->>Agent: collect a platform or hardware quote
  Agent->>Gate: attestation evidence and hardware quote
  Gate->>Gate: verify attestation evidence
  Gate->>Vendor: verify quote with the pinned vendor root
  Vendor-->>Gate: quote is valid
  Gate->>Gate: bind definition, instance, and proof nonce
```

A real TPM or Secure Enclave deployment replaces the quote adapter with a
vendor-specific parser. The gate only trusts a pinned vendor root.

## Evidence checkpoint and anchor

```mermaid
flowchart LR
  Gate["Gate"] --> Receipt["Signed receipt"]
  Receipt --> Log["Append-only hash chain"]
  Log --> CP["Signed checkpoint"]
  CP --> Anchor["External anchor or transparency log"]
  CP --> Auditor["Auditor"]
```

A checkpoint lets an auditor detect a truncated evidence log. The anchor is
external to the local database; the gate cannot prove its own log was not
deleted.

## Trust-anchor rotation

```mermaid
flowchart LR
  Root["Current root key"] -->|"sign anchor set"| Set["Signed anchor set"]
  Set --> Verifier["Verifier at time T"]
  Verifier --> Active["Active anchors"]
  Verifier --> Expired["Expired or revoked anchors"]
  Active --> Store["New TrustStore"]
  Store --> Authority["Authority"]
  Store --> Gate["Gate"]
  Expired --> Audit["Rotation audit record"]
```

The set records `not_before`, `not_after`, `successor`, and `revoked` for each
anchor. The verifier includes only active keys at the decision time. The operator
still owns the rotation windows and the revocation runbook.
