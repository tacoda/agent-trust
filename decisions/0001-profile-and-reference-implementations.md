# 0001 — Open standard plus reference implementation

**Status:** Accepted
**Date:** 2026-12-11
**Ported from:** `agent-registries/decisions/0013-standard-and-reference.md`

## Context

A library alone gives fast adoption but no interoperability guarantee. A
contract that lives only in one implementation is not a contract. A formal
standard alone gives neutrality but no executable proof.

## Decision

Build three layers, in this order:

1. a small normative profile: canonical JSON, envelope, schemas, scope grammar,
   snapshot freshness, proof and receipt rules, verification order, deny codes;
2. an open conformance suite: fixed vectors, fixtures, and expected verdicts;
3. a reference implementation and demonstration.

The profile is proposed to the AAIF Identity & Trust working group. Until an SDO
adopts it, Agent Trust is an open specification and profile, not a formal standard.

## Consequences

- The contract survives any single implementation or vendor.
- A second implementation proves interoperability by passing the fixtures.
- The profile must be versioned and maintained.
- Formal standardization, if needed, comes after running code.

## Alternatives

- **Library only.** No cross-org trust and no independent verifier.
- **Formal standard first.** Slow, abstract, and unproven.
- **Proprietary suite with an open SDK.** Relying parties still cannot verify
  without the vendor.
