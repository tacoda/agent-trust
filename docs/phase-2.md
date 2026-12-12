# Phase 2 — Gate, evidence, CLI verification

Status: complete for the local loop.

Phase 2 adds the enforcement point and the evidence log. The gate verifies one
action in a fixed order, fails closed, and emits a signed receipt for allow and
deny. The evidence log stores receipts in an append-only hash chain and exports
a bundle an auditor can verify.

## Deliverables

### `signet-gate`

- Ordered verification: credential, proof, nonce, snapshot, bindings,
  attestation, delegation chain, effective scope, object state, policy, receipt.
- Trust anchors for the authority, registry, gate, and object-state connector.
- Snapshot freshness, rollback, and equivocation checks via a registry client.
- Proof nonce cache to reject replay.
- Optional signed-grant input for the signed scope layer.
- Delegation chain re-check on every action; a revoked parent denies the child.
- Object-state and policy adapter protocols.
- Receipt emission for allow and deny, signed by the gate key.
- Fail-closed behavior when the receipt sink is missing and receipts are
  required.

### `signet-evidence`

- Append-only SQLite receipt log.
- Gate signature verification on append and on verification.
- Hash chain over the canonical receipt envelope bytes.
- `verify`, `checkpoint`, and `export`.
- `verify_bundle` for an exported bundle.
- No authority keys and no allow/deny decisions.
- Export excludes trust anchors; the auditor supplies them.

### `signet-cli`

- `signet gate check` with credential, proof, optional signed grant, and
  optional object-state requirement.
- `signet verify receipt` with the local gate key or a pinned `--gate-key`.
- `signet evidence verify` and `signet evidence export`.
- Gate and evidence checks in `signet demo`.

## Acceptance evidence

| Criterion | Evidence |
|---|---|
| Every fixture in the core conformance matrix still passes | `uv run signet-conformance run` |
| Gate allows a valid action | `tests/gate/test_gate.py::test_allow_and_receipt`, `signet demo` |
| Expired credential denied | `test_expired_credential_denied` |
| Revoked grant denied | `test_revoked_grant_denied` |
| Replayed snapshot denied | `test_registry_rollback_denied` |
| Wrong proof or replay denied | `test_proof_replay_denied`, core fixtures |
| Scope not covered denied | `test_scope_denied` |
| Narrowed scope allows only the covered request | `test_scope_narrowed_allows_covered_request` |
| Parent revoked denies child | `test_parent_revocation_denies_child` |
| Attestation below minimum denied | `test_attestation_too_weak` |
| Object state suspended denied | `test_object_state_suspended` |
| Policy denial denied | `test_policy_denied` |
| Missing receipt sink denies | `test_missing_evidence_sink_denies`, `signet demo` |
| Receipt verifies offline | `test_allow_and_receipt`, `tests/cli/test_gate_cli.py` |
| Tampered receipt fails verification | `test_tampered_receipt_is_rejected_on_append`, `test_tampered_receipt_denied`, CLI test |
| Evidence chain verifies and exports | `tests/evidence/test_evidence.py`, `signet demo`, CLI test |

`signet demo` now prints eighteen checks, all `true`, including gate allow, gate
deny on a revoked grant, receipt verification, tampered-receipt rejection,
missing-receipt-sink denial, and evidence-chain verification.

## Gate order

1. Credential signature and window.
2. Proof of possession and request binding.
3. Proof nonce replay.
4. Signed registry snapshot: signature, freshness, rollback, equivocation.
5. Principal, account, definition, instance, and grant bindings.
6. Attestation minimum.
7. Delegation chain and attenuation.
8. Effective scope, including an optional signed grant.
9. Object state, when required.
10. Policy adapter.
11. Receipt emission.

A deny at any step stops the flow. A receipt records the decision and the
evidence known at that point.

## Receipt contract

The receipt payload is `signet.receipt.v1`:

- decision, reason, and gate id;
- credential hash, account, action, resource, input hash;
- registry id, version, and Merkle root used;
- timestamp and verified claims.

The gate signs the receipt with its own key. The evidence log hashes the
canonical envelope and chains it to the previous receipt:

```text
entry_hash = SHA-256(b"signet.evidence.v1" || prev_hash || envelope_bytes)
```

The first receipt has no previous hash. An exported bundle carries the receipts,
their chain hashes, and a checkpoint. It does not carry trust anchors.

## Known limits

- The gate reads a full signed snapshot per decision. Partial reads with a chain
  of proofs are a later optimization.
- The object-state and policy adapters are protocols. Phase 2 ships no real
  connector or policy engine.
- The gate's nonce cache and last-seen snapshot are in memory. A restart loses
  them; production deployments persist them.
- The evidence store is SQLite with a single writer. A transparency log or
  external sink is a later backend.
- The local Unix socket still has no mTLS or operator token.
- There is no Open Refinery integration yet.

## Next phase

Phase 3 adds:

- `signet-attest`: self and launcher adapters, optional container measurement.
- `signet-connect`: one real object-state connector and a generic HTTP
  connector.
- Gate enforcement of a required attestation strength and object state.
- Connector outage behavior: deny actions that require object state.
