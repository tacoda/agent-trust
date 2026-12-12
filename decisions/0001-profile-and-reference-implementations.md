# 0001 — Open profile plus reference implementations

**Status:** Accepted
**Date:** 2026-12-11
**Ported from:** `agent-registries/decisions/0013-standard-and-reference.md`

## Context

A library alone gives fast adoption but no interoperability guarantee. A
contract that lives only in one implementation is not a contract. A formal
standard alone gives neutrality but no executable proof; the Keystone thread
published a registry source contract and the evidence stayed unbuilt.

## Decision

Build three layers, in this order:

1. a small normative profile: canonical JSON, envelope, schemas, scope grammar,
   snapshot freshness, proof and receipt rules, verification order, deny codes;
2. an open conformance suite: fixed vectors, fixtures, and expected verdicts;
3. reference implementations as products.

The profile is not called a formal standard. It is an open specification, a
profile, or a reference architecture until an SDO adopts it.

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
