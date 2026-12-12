# 0010 — Gate as a library, receipts signed by a separate gate key

**Status:** Accepted
**Date:** 2026-12-12

## Context

The gate is the enforcement point. It must decide one action against a
credential, a proof, a fresh signed snapshot, the delegation chain, attestation,
object state, and policy. It must record evidence a third party can verify
without trusting the operator's logs.

The gate must not become a unified stack. It must not issue credentials, own the
directory, store evidence long-term, or run a policy engine.

## Decision

- The gate is a library with explicit adapters for policy, object state, and
  evidence. It does not import those products.
- The gate signs a `signet.receipt.v1` payload with its own key for every allow
  and deny.
- Receipts are appended through an `EvidenceSink` protocol. The evidence store
  verifies the gate signature on append.
- The evidence store keeps an append-only hash chain over canonical receipt
  envelopes and exports a bundle without trust anchors.
- The gate fails closed when a required receipt cannot be written.
- The gate reads a full signed snapshot for consistency in Phase 2. Partial
  reads with inclusion proofs are a later optimization.
- The nonce cache and last-seen snapshot are in memory in Phase 2. Production
  deployments persist them.

## Consequences

- The gate has a small surface and no dependency on the evidence, policy, or
  connector products.
- Every decision has a verifiable receipt.
- A missing evidence sink is a denial when receipts are required.
- The gate is replaceable by another implementation of the verification order
  and receipt contract.
- A restart loses replay and rollback memory unless the deployment persists it.
