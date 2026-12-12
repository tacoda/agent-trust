# 0013 — Security defaults are strict and fail closed

**Status:** Accepted
**Date:** 2026-12-12

## Context

A trust-standard library with permissive defaults will be deployed permissively.
Every optional check becomes a missing check in practice.

## Decision

The reference gate and CLI default to:

- a signed grant required (`require_signed_grant=True`);
- a definition publisher signature required and the publisher key pinned;
- attestation evidence required (`require_attestation_evidence=True`);
- a minimum attestation strength configured by the deployment;
- an issuer binding and a registry binding configured by the CLI;
- persistent proof-nonce and last-seen-snapshot state;
- a signed receipt required for allow and deny;
- ML-DSA-65 or ML-DSA-87 for new objects, with Ed25519 only under an explicit
  legacy policy.

The library keeps test seams (in-memory state, no evidence sink) for unit tests.
The CLI never uses those seams. Documentation marks them as non-production.

## Consequences

- A deployment that wants a weaker mode must opt in explicitly.
- The CLI tests must supply attestation evidence and a signed grant, which they
  do.
- Security review is simpler: the default path is the strict path.
