# 0004 — Signed snapshots with version and Merkle root

**Status:** Accepted
**Date:** 2026-12-11
**Ported from:** `agent-registries/decisions/0005-signed-snapshots.md`

## Context

A registry is mutable. A signature over an old read is still a valid signature.
Without freshness, a gate accepts yesterday's clean status. Without tamper
evidence, a registry operator can serve different answers to different gates.

## Decision

Every read returns a signed `agent-trust.registry.snapshot.v1` containing
`registry_id`, monotonic `version`, `prev_version`, `prev_root`, `issued_at`,
`expires_at`, `entity_count`, the requested entities with hashes, a Merkle root
over all `(id, entity_hash)` leaves, and `event_seq`/`event_hash`.

The gate:

1. verifies the registry signature against a pinned key;
2. rejects a version below the last seen version;
3. rejects the same version with a different root;
4. rejects expired or older-than-`max_age` snapshots;
5. verifies each entity hash and each inclusion proof;
6. rejects a snapshot older than the grant's `min_registry_version`.

## Consequences

- Replay, rollback, and substitution become explicit deny reasons.
- A partial read is verifiable without trusting the transport.
- The gate must persist `(registry_id, version, root)` for rollback protection.
- A registry that cannot serve a fresh snapshot blocks work; that is intended
  fail-closed behavior.
