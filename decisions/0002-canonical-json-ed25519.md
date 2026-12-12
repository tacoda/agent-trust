# 0002 — Canonical JSON, Ed25519, algorithm-agile envelope

**Status:** Accepted
**Date:** 2026-12-11
**Ported from:** `agent-registries/decisions/0003-crypto-profile.md`

## Context

Every signed object needs one unambiguous byte representation. JWT/JOSE brings
base64url nesting and algorithm-confusion history. JCS (RFC 8785) is correct but
broad: floats, number formatting, and Unicode edge cases invite divergence
between languages.

## Decision

Define Signet Canonical JSON (SCJ):

- UTF-8, no BOM, NFC strings, no lone surrogates.
- Object keys sorted by Unicode code point, no insignificant whitespace.
- Integers only in the safe range; no floats; timestamps are integer epoch
  seconds.
- Minimal string escapes; duplicate keys rejected.
- Arrays preserve order.

Sign with Ed25519 over:

```text
b"signet.v1." + payload_type + b"\x00" + SCJ(payload)
```

Use an envelope with `payload` and `sig` (`alg`, `kid`, `value`, optional empty
`crit`). The key id is `ed25519:` plus base64url(SHA-256(raw public key)).

## Consequences

- One canonical form, testable with fixed vectors in every language.
- No JOSE dependency and no algorithm-confusion surface.
- Post-quantum signatures are a new `alg`, not a new format.
- Implementers must implement SCJ correctly; the fixtures are mandatory.
