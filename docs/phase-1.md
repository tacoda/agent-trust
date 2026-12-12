# Phase 1 — Registry, authority, agent, CLI

Status: complete for the local loop.

Phase 1 turns the profile into a working identity and authority loop. A
principal registers an agent, an operator publishes a definition, the authority
issues a grant and a short-lived credential, the agent produces a proof, and the
registry signs versioned snapshots that a verifier can check.

## Deliverables

### `signet-registry`

- SQLite store for principals, accounts, definitions, instances, grants, events,
  and idempotency records.
- One transaction per write: entity update, event append, idempotency record.
- Append-only hash-chained events; the registry version equals the last event
  sequence.
- Signed snapshots with `prev_version`, `prev_root`, `event_seq`, `event_hash`,
  `entity_count`, and a Merkle root over all entities.
- Full reads and partial reads with inclusion proofs.
- `transfer`, `narrow`, `suspend`, `revoke`, `deprecate`, and `retire` with
  explicit transitions.
- Agent accounts (`account:`, `agent:`, `instance:`, `run:`) are rejected as
  writers.
- Optional `expected_version` for lost-update protection.
- Idempotency keys for writes.
- HTTP/JSON over a Unix socket, mode `0600`, with the same `snapshot` and
  `register` surface as the library.

### `signet-authority`

- Local Ed25519 signer behind a `Signer` protocol.
- Grant issuance with account-ceiling checks, budget, depth, expiry, and
  `delegable_to` attenuation.
- Delegated grant issuance with parent-chain checks.
- Credential issuance bound to the principal, account, definition digest,
  instance key, grant, attestation strength, and registry version.
- Fresh signed snapshot verification with rollback and equivocation checks.
- Refuses inactive accounts, unpublished definitions, revoked grants, expired
  instances, key mismatches, and attestation mismatches.
- TTL capped by the instance and grant lifetimes.

### `signet-agent`

- Instance key generation and custody.
- Credential verification and cache.
- Proof of possession bound to the action, resource, input hash, credential
  hash, nonce, and time window.
- Local allowlist and maximum proof TTL.
- Rotation: generate a new key, clear the current credential, keep the old key
  until its credential expires.
- No public API returns the private key.

### `signet-cli`

- `signet init`, `signet demo`.
- `signet registry` operations, snapshots, events, and `serve`.
- `signet authority` grant and credential issuance.
- `signet agent` load, proof, status, rotate, allowlist.
- `--json` output and stable exit codes.
- `--socket` switches the registry backend to the Unix-socket client.

## Acceptance evidence

| Criterion | Evidence |
|---|---|
| Two-state drift fixture | `tests/registry/test_registry.py::test_two_state_drift`, `signet demo` |
| Replay of an old snapshot rejected | `test_snapshot_rollback`, `test_two_state_drift`, `signet demo` |
| Revoked grant rejected after version advance | `tests/authority/test_authority.py::test_inactive_grant_refused`, `signet demo` |
| Delegated child with a wider scope rejected | `test_delegation_widen_denied`, `signet demo` |
| Agent private key cannot be exported | `tests/agent/test_agent.py::test_private_key_is_not_exported`, `signet demo` |
| Authority refuses an inactive account or definition | `test_inactive_account_refused`, `test_unpublished_definition_refused`, `signet demo` |
| Authority works over the Unix socket | `tests/registry/test_server.py::test_authority_over_unix_socket` |

`signet demo` prints eleven checks, all `true`, including the two-state drift,
snapshot replay, revoked grant, inactive account, unpublished definition, and
private-key checks.

## Design notes

- **Credential issuance uses a full snapshot.** Grant issuance uses a partial
  snapshot for the account and parent. Credential issuance needs the principal,
  account, definition, instance, and grant at one registry version, so it reads
  all entities. Phase 2 can add a consistent partial read if the registry grows.
- **The registry signs snapshots; the authority signs credentials and grants.**
  The two keys are separate. The registry never signs a credential.
- **The authority has no durable state.** It keeps the last seen snapshot in
  memory for rollback detection. A restart loses that memory; Phase 2 moves the
  persistent rollback state into the gate.
- **Grant issuance idempotency is registry-level.** A retried issuance with the
  same idempotency key does not duplicate the grant record, but the signed grant
  envelope may differ because the issuance time and nonce are new. Phase 2 can
  add an authority-side idempotency record.
- **Attestation is the registered instance field.** The authority refuses a
  credential whose requested strength differs from the registered instance. The
  measurement adapters in Phase 3 will produce that field from a real launch.

## Known limits

- SQLite is a single-writer store. The store interface protects a later Postgres
  adapter.
- The local Unix socket has no mTLS or operator token. It relies on `0600`
  socket permissions. Network deployment and mTLS are Phase 5 work.
- The authority and CLI are not hardened for untrusted local users.
- There is no gate, receipt, or object-state check yet. Those are Phase 2 and
  Phase 3.

## Next phase

Phase 2 adds:

- `signet-gate`: ordered verification, deny codes, effective scope, delegation
  chain, policy and object-state hooks, receipt emission.
- `signet-evidence`: append-only receipt log, hash chain, verify, export.
- `signet verify`: offline receipt and credential verification.
- A conformance runner against the real gate.
