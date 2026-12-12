# 05 — Verification order and denial codes

The gate answers one question: allow or deny this action now, with evidence. It
runs the checks below in order and fails closed at every step.

Core provides the primitives. The gate owns state: trust anchors, snapshot
cache, last-seen versions, nonce cache, receipt key, and policy adapter.

Gate state that affects a deny decision MUST survive a restart. The nonce cache,
last-seen snapshot version, and last-seen root are replay and rollback defenses;
an in-memory cache that is empty after a restart is not sufficient for
`agent-trust/v0.1`.

Algorithm policy is part of trusted configuration. A verifier accepts only
`ML-DSA-65` and `ML-DSA-87`.

## Ordered checks

1. **Credential signature.** Verify the credential envelope against a pinned
   issuer key. Reject unknown keys, bad signatures, algorithms outside the
   policy, and critical extensions.
2. **Credential window.** `iat <= now < exp`. Apply a configured clock skew, but
   do not widen the window by default.
3. **Credential model.** Validate the payload. The definition field is a digest;
   the key field is a public key; the attestation value is one of `self`,
   `launcher`, `platform`, `hardware`.
4. **Proof of possession.** Verify the proof envelope against the instance key
   in the credential. Check the proof's action, resource, and input hash against
   the request. Check the proof's `credential_hash`.
5. **Snapshot signature and freshness.** Verify the registry envelope against a
   pinned registry key. Check the time window, `max_age`, `max_ttl`,
   `min_version`, rollback, and equivocation.
6. **Snapshot integrity.** Recompute each entity hash. Verify inclusion proofs
   for partial reads. Recompute the root for a full read.
7. **Bindings.** Resolve the principal, account, definition, instance, and grant
   from the snapshot. Check that:
   - the principal is accountable for the account;
   - the account ceiling covers the grant;
   - the definition belongs to the account and is published;
   - the definition digest in the credential matches the current revision;
   - the instance belongs to the definition and is active;
   - the grant belongs to the account and is active;
   - when policy requires, the publisher signature over the definition id and
     digest verifies against a pinned publisher key.
8. **Attestation.** The credential's strength meets the gate's minimum. If the
   request carries attestation evidence, verify its signature against a pinned
   attestation key, check that its definition digest matches the current
   definition record, that its instance matches the credential, and that its
   strength matches the credential. If the gate requires evidence, a missing
   evidence is `attestation_invalid`. If a hardware quote is present, verify it
   against a pinned vendor root and bind its definition, instance, and proof
   nonce; a required quote is a denial when missing.
9. **Effective scope.** Intersect the signed grant, the registry grant record,
   and the account ceiling. Check that the effective scope covers the request.
10. **Delegation.** If the grant has a parent, verify the chain: parent link,
    expiry, depth, scope subset, budget subset, `delegable_to`, and minimum
    registry version. Re-check the chain on every action; a revoked parent
    invalidates the child without a second revocation call.
11. **Object state.** If policy requires target state, verify a short-lived
    signed statement from a connector. `suspended`, `revoked`, `unknown`, and
    stale statements deny. A connector outage, a missing connector, or a
    statement for another object also denies.
12. **Policy.** Pass the verified claims to the external policy decision point.
    Deny overrides. A policy engine outage is a denial when policy is required.
13. **Receipt.** Sign a receipt for allow and deny. Include the credential hash,
    action, resource, input hash, registry version, Merkle root, decision,
    reason, and timestamp. If receipts are required and the sink is unavailable,
    deny.

## Core versus gate

| Check | Core function | Gate state |
|---|---|---|
| Envelope | `crypto.verify` | trust anchors |
| Credential window | `verify.credential` | clock, skew |
| Snapshot freshness | `verify.snapshot` | last-seen version/root, max age/TTL |
| Proof binding | `verify.proof` | nonce cache |
| Delegation | `verify.delegation` | chain resolution |
| Scope | `scope.effective`, `scope.subset` | none |
| Definition publisher | `verify.definition_publisher` | publisher store |
| Attestation | `verify.attestation` | minimum strength |
| Hardware quote | `verify.hardware_quote` | vendor store, max age |
| Receipt | `verify.receipt` | receipt key, sink |

Core never reads a clock. The caller passes `now` in integer epoch seconds.

## Denial codes

The strings are stable. A change is a breaking profile change.

### Envelope and canonical form

| Code | Cause |
|---|---|
| `envelope_invalid` | Envelope shape or field type |
| `untrusted_key` | Key id is not pinned |
| `signature_invalid` | Signature does not verify |
| `algorithm_not_allowed` | `alg` is outside the verifier's policy |
| `payload_type_mismatch` | Payload type differs from the expected type |
| `unsupported_critical_extension` | Non-empty `crit` |
| `canonical_json_invalid` | AT-CJ value rules violated |

### Credential, grant, proof, snapshot

| Code | Cause |
|---|---|
| `credential_invalid` | Credential model invalid |
| `credential_expired` | `now >= exp` |
| `credential_not_yet_valid` | `iat > now` |
| `grant_invalid` | Grant model invalid |
| `grant_expired` | `now >= exp` |
| `grant_not_yet_valid` | `iat > now` |
| `proof_invalid` | Proof model or lifetime invalid |
| `proof_expired` | `now >= exp` |
| `proof_not_yet_valid` | `iat > now` |
| `proof_binding_mismatch` | Credential, action, resource, or input differs |
| `proof_key_mismatch` | Proof key is not the credential key |
| `proof_replay` | Proof nonce was already accepted |
| `registry_signature_invalid` | Snapshot signature or key invalid |
| `registry_rollback` | Version moved backwards |
| `registry_equivocation` | Same version, different root |
| `registry_mismatch` | Wrong registry |
| `snapshot_not_yet_valid` | Issued in the future |
| `snapshot_stale` | Expired or older than `max_age` |
| `snapshot_too_old` | Below `min_version` |
| `snapshot_ttl_too_long` | Lifetime exceeds `max_ttl` |
| `snapshot_invalid` | Snapshot model invalid |
| `entity_hash_mismatch` | Entity hash does not match its payload |
| `merkle_root_mismatch` | Full read root does not match |
| `merkle_proof_invalid` | Missing or invalid inclusion proof |

### Directory and authority

| Code | Cause |
|---|---|
| `entity_not_found` | Requested entity is not in the snapshot |
| `entity_not_active` | Entity status is not clean |
| `definition_not_published` | Definition is not published |
| `definition_digest_mismatch` | Credential digest differs from the revision |
| `definition_publisher_missing` | Definition has no publisher signature |
| `definition_publisher_invalid` | Publisher signature does not bind the definition |
| `scope_denied` | Effective scope does not cover the request |
| `scope_widen_denied` | Child scope is not a subset |
| `delegation_invalid` | Chain, budget, or `delegable_to` invalid |
| `delegation_depth_exceeded` | Child does not consume depth |
| `delegation_expiry_exceeded` | Child outlives its parent |
| `attestation_invalid` | Evidence invalid or from the future |
| `attestation_too_weak` | Strength below the gate minimum |

### Object state, policy, receipt

| Code | Cause |
|---|---|
| `object_state_suspended` | Target is suspended |
| `object_state_revoked` | Target is revoked |
| `object_state_unknown` | Target state is unknown |
| `object_state_stale` | Statement expired or not yet valid |
| `policy_denied` | External policy denied |
| `receipt_invalid` | Receipt invalid or from the future |
| `receipt_stale` | Receipt older than `max_age` |
| `receipt_required` | Decision could not be recorded |
| `clock_skew` | Caller clock is outside the configured skew |

## Receipt

Every decision emits a signed receipt, including denials. A receipt names:

- `decision` and `reason`;
- the credential hash, account, action, resource, and input hash;
- the registry id, version, and Merkle root used;
- the gate id and timestamp;
- optional verified claims for the policy audit.

A third party verifies the receipt with the gate's pinned key. It can fetch the
snapshot at the receipt's version, verify the registry key, and replay the
decision. The operator's logs are evidence to be checked, not trust anchors.

## Fail-closed rules

- Missing trust anchor: deny.
- Missing or expired snapshot: deny.
- Missing proof: deny.
- Registry unavailable: use a cached snapshot until its TTL, then deny.
- Authority unavailable: existing credentials work until expiry; new launches
  fail.
- Policy engine unavailable: deny when policy is required.
- Receipt sink unavailable: deny when receipts are required.
- Connector unavailable: deny actions that require object state.
- Clock outside skew: deny `clock_skew`.

A low-assurance development mode may relax attestation and object-state
requirements. It MUST be explicit, MUST be visible in the receipt, and MUST NOT
be the default.

`verification_failed` is a generic fallback used only when a verifier cannot
classify a failure. It is not a policy decision. A conforming verifier should
prefer a specific code above it.
