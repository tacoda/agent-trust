# 0010 — Gate as a library; receipts signed by a separate gate key

**Status:** Accepted
**Date:** 2026-12-12
**Updated:** 2026-12-12 for persistent gate state.

## Context

The gate is the enforcement point. It must decide one action against a
credential, a proof, a fresh signed snapshot, the delegation chain, attestation,
object state, and policy. It must record evidence a third party can verify
without trusting the operator's logs.

The gate must not become a unified stack. It must not issue credentials, own the
directory, store evidence long-term, or run a policy engine.

## Decision

- The gate is a library with explicit adapters for policy, object state, and
  evidence. It does not import those modules.
- The gate signs an `agent-trust.receipt.v1` payload with its own key for every allow
  and deny.
- Receipts are appended through an `EvidenceSink` protocol. The evidence store
  verifies the gate signature on append.
- The evidence store keeps an append-only hash chain over canonical receipt
  envelopes and exports a bundle without trust anchors.
- The gate fails closed when a required receipt cannot be written.
- The gate reads a full signed snapshot for consistency in v0.1. Partial reads
  with inclusion proofs are a later optimization.
- Proof nonces and last-seen snapshot versions and roots are persisted through a
  `GateStateStore` (SQLite in the reference CLI). The in-memory fallback exists
  only for unit tests; production must configure a persistent store.
- The gate requires a signed grant and an issuer binding by default. The CLI
  also sets the registry binding.

## Consequences

- The gate has a small surface and no dependency on the evidence, policy, or
  connector modules.
- Every decision has a verifiable receipt.
- A missing evidence sink is a denial when receipts are required.
- A restart does not reopen a replay or rollback window when a persistent state
  store is configured.
- The gate is replaceable by another implementation of the verification order
  and receipt contract.
