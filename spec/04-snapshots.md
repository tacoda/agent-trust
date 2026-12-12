# 04 — Signed registry snapshots

A credential is immutable. The directory is mutable. A signature over an old
directory read is still a valid signature, so freshness and tamper evidence are
part of the snapshot, not the transport.

## Why a snapshot

A gate needs five things from the directory:

1. the principal, account, definition, instance, and grant records;
2. each record's current status;
3. a version that moves forward;
4. a root that commits to the exact records;
5. a bounded validity window.

A signed snapshot carries all five. A plain signed read carries only the first
two.

## Payload

```json
{
  "type": "agent-trust.registry.snapshot.v1",
  "registry_id": "registry:acme",
  "version": 42,
  "prev_version": 41,
  "prev_root": "sha256:...",
  "issued_at": 1786000000,
  "expires_at": 1786000060,
  "entity_count": 120,
  "entities": [
    {
      "id": "account:deploy-bot",
      "entity": { "kind": "account", "...": "..." },
      "hash": "sha256:...",
      "proof": [
        {"side": "left", "hash": "sha256:..."},
        {"side": "right", "hash": "sha256:..."}
      ]
    }
  ],
  "merkle_root": "sha256:...",
  "event_seq": 42,
  "event_hash": "sha256:..."
}
```

Rules:

- `version` is monotonic and equals the last event sequence.
- `prev_version` and `prev_root` are both present or both absent. A genesis
  snapshot has `version` 0 or 1 and may use the empty root.
- `issued_at` and `expires_at` are integer epoch seconds, and
  `expires_at > issued_at`.
- `entity_count` is the total number of entities in the registry at this
  version, not the number returned.
- `entities` are sorted by `id` and unique.
- Each `entity` is the full record. Its `id` MUST match the entry `id`.
- `hash` is `sha256:<hex>` over `AT-CJ(entity)`.
- `merkle_root` commits to all `(id, hash)` leaves in the registry, not just
  the returned subset.
- `proof` is present for partial reads. It is a list of sibling steps.
- `event_seq` and `event_hash` let an auditor locate the event chain position.

## Entity hash

```text
entity_hash = "sha256:" + hex(SHA-256(AT-CJ(entity)))
```

The hash covers the exact entity object in the snapshot. A registry that stores
a model with defaults MUST serialize the same complete object it hashes. A
verifier hashes the wire object, not a parsed model.

## Merkle tree

Leaves are ordered by entity id. The hash functions are domain-separated:

```text
leaf = SHA-256(0x00 || id_utf8 || 0x00 || entity_digest_bytes)
node = SHA-256(0x01 || left_bytes || right_bytes)
empty_root = SHA-256(b"agent-trust.merkle.v1.empty")
```

- A leaf input is the entity id and the 32 raw digest bytes, not the hex text.
- Levels pair adjacent nodes from left to right.
- When a level has an odd number of nodes, the last node is promoted unchanged
  to the next level. It is never duplicated.
- The root of an empty tree is `empty_root`.
- The root of a tree with one leaf is that leaf.

Promotion rather than duplication avoids the duplicate-leaf ambiguity that
affected early Bitcoin Merkle proofs. A proof for a promoted node simply has no
step at that level.

## Inclusion proof

A proof is a list of steps from the leaf upward:

```json
[{"side": "right", "hash": "sha256:..."}, {"side": "left", "hash": "sha256:..."}]
```

Verification:

```text
current = leaf
for step in proof:
    if step.side == "left":  current = node(step.hash, current)
    if step.side == "right": current = node(current, step.hash)
accept if current == merkle_root
```

A full read MUST recompute the root from all entities and compare it to the
signed `merkle_root`. A partial read MUST verify an inclusion proof for every
returned entity. A partial read without a proof is `merkle_proof_invalid`.

## Freshness

The gate checks, in order:

1. `issued_at <= now`.
2. `now < expires_at`.
3. `now - issued_at <= max_age`, when configured.
4. `expires_at - issued_at <= max_ttl`, when configured.
5. `version >= min_version`, when the grant names a minimum version.
6. `version >= last_seen.version`.
7. If `version == last_seen.version`, `merkle_root == last_seen.merkle_root`.
8. `registry_id == last_seen.registry_id`.

Failure codes:

| Code | Cause |
|---|---|
| `snapshot_not_yet_valid` | `issued_at` is in the future |
| `snapshot_stale` | Expired or older than `max_age` |
| `snapshot_ttl_too_long` | Validity window exceeds `max_ttl` |
| `snapshot_too_old` | Version is below `min_version` |
| `registry_rollback` | Version moved backwards |
| `registry_equivocation` | Same version, different root |
| `registry_mismatch` | Snapshot is from another registry |

A gate persists `(registry_id, version, merkle_root)` for each registry it
trusts. An in-memory cache loses rollback protection across a restart; a
high-assurance deployment persists it.

## Partial reads

A registry MAY return only the entities a gate asks for. It still signs the full
root and `entity_count`. Each returned entity carries a proof.

A gate MUST NOT treat a partial read as a complete directory. It checks only the
entities it requested and the proofs against the signed root.

## Cache and failure behavior

A gate may cache a snapshot for at most its `expires_at` or `max_age`, whichever
is sooner. When the cache expires or the registry is unavailable:

- the gate denies actions that require a fresh directory fact;
- it does not fall back to an unsigned read;
- it does not accept a snapshot older than the last version it saw.

This is fail-closed behavior. A short TTL is the intended production setting for
high-assurance deployments.

## What a snapshot does not prove

- It does not prove the registry operator is honest. It proves the operator
  signed this root at this version.
- It does not prove the target object is active. That is the object-state
  broker's job.
- It does not prove the agent behaves correctly. Identity binds the definition,
  not the output.
- It does not replace an event log. It commits to a position in one.
