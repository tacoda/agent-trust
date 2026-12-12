# 0002 — Canonical JSON and ML-DSA

**Status:** Accepted
**Date:** 2026-12-11
**Supersedes:** the Ed25519-first version of this decision.

## Context

Every signed object needs one unambiguous byte representation. JWT/JOSE brings
base64url nesting and algorithm-confusion history. JCS (RFC 8785) is correct but
broad: floats, number formatting, and Unicode edge cases invite divergence
between languages.

Agent identity is security-critical and long-lived. A signature algorithm that a
future quantum computer can break undermines the trust chain, especially for
long-lived principals and definitions.

## Decision

Define Agent Trust Canonical JSON (AT-CJ):

- UTF-8, no BOM, NFC strings, no lone surrogates.
- Object keys sorted by Unicode code point, no insignificant whitespace.
- Integers only in the safe range; no floats; timestamps are integer epoch
  seconds.
- Minimal string escapes; duplicate keys rejected.
- Arrays preserve order.

Sign new objects with **ML-DSA-65** (default) or **ML-DSA-87** (high assurance
and CNSA 2.0 profiles) over:

```text
b"agent-trust.v1." + payload_type + b"\x00" + AT-CJ(payload)
```

Use an envelope with `payload` and `sig` (`alg`, `kid`, `value`, optional empty
`crit`). The key id is `<alg>:` plus base64url(SHA-256(raw public key)).

`Ed25519` is verification-only for legacy migration. It MUST NOT sign a new
object. RSA, hybrid, and multi-key keyset envelopes are out of scope.

## Consequences

- One canonical form, testable with fixed vectors in every language.
- No JOSE dependency and no algorithm-confusion surface.
- Post-quantum signatures are a new `alg`, not a new format.
- Envelopes are larger (about 3.4 KB for ML-DSA-65 and 4.7 KB for ML-DSA-87).
- Implementers must implement AT-CJ correctly; the fixtures are mandatory.
- Legacy Ed25519 vectors remain in the suite to prove verifier policy.

## Alternatives

- **Ed25519 only.** Small and fast, but not post-quantum.
- **Hybrid signatures.** More complex, more bytes, and a downgrade surface; a
  migration is a re-issuance, not a hybrid envelope.
- **RSA.** Large keys, slow, and no benefit for this profile.
