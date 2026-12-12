# 02 — Envelope, keys, and ML-DSA

## Algorithms

| `alg` | Use | Public key | Signature |
|---|---|---|---|
| `ML-DSA-65` | Default for new objects | 1952 bytes | 3309 bytes |
| `ML-DSA-87` | High assurance and CNSA 2.0 profiles | 2592 bytes | 4627 bytes |
| `Ed25519` | Legacy verification only | 32 bytes | 64 bytes |

New credentials, grants, snapshots, receipts, attestations, and object-state
records MUST be signed with `ML-DSA-65` or `ML-DSA-87`. `Ed25519` is accepted
only by a verifier configured for legacy migration, and it MUST NOT be used to
issue new objects. RSA, hybrid, and multi-key keyset envelopes are not part of
`agent-trust/v0.1`.

`ML-DSA-65` is the default. `ML-DSA-87` is for deployments that require the
higher NIST security category or CNSA 2.0 alignment. The choice is a deployment
policy, not a negotiation. A verifier MUST reject an algorithm that its trust
store does not allow.

## Signed bytes

A signature covers exactly:

```text
b"agent-trust.v1." + payload_type_utf8 + b"\x00" + AT-CJ(payload)
```

- `payload_type` is a string such as `agent-trust.credential.v1` or
  `agent-trust.definition-publisher.v1`.
- `AT-CJ(payload)` is the canonical bytes from [01-canonical-json.md](01-canonical-json.md).
- The payload MUST be a JSON object and MUST contain `"type"` equal to
  `payload_type`.

The envelope does not carry the payload type separately. The verifier is told
which type it expects. This prevents an envelope from being replayed as another
type.

## Envelope

```json
{
  "payload": { "type": "agent-trust.credential.v1", "...": "..." },
  "sig": {
    "alg": "ML-DSA-65",
    "kid": "ml-dsa-65:...",
    "value": "..."
  }
}
```

Rules:

- The envelope has exactly `payload` and `sig`. Unknown top-level fields are
  rejected.
- `sig` has `alg`, `kid`, `value`, and optional `crit`. Unknown fields are
  rejected.
- `alg` MUST be `ML-DSA-65` or `ML-DSA-87` for a new object. A verifier MAY
  accept `Ed25519` only when an explicit legacy policy enables it and the trust
  store pins an Ed25519 key. Any other algorithm is `algorithm_not_allowed`.
- `crit` MUST be absent or an empty array in v0.1. A non-empty list is
  `unsupported_critical_extension`.
- `value` is unpadded base64url of the raw ML-DSA signature, or of the 64-byte
  Ed25519 signature in legacy mode.
- `kid` is a key id, not a public key. See below.

## Key encodings

All binary values use base64url without `=` padding.

| Value | Encoding | Example shape |
|---|---|---|
| ML-DSA-65 public key | `ml-dsa-65:` + base64url(1952 raw bytes) | `ml-dsa-65:A6EH...` |
| ML-DSA-87 public key | `ml-dsa-87:` + base64url(2592 raw bytes) | `ml-dsa-87:B7FI...` |
| ML-DSA-65 key id | `ml-dsa-65:` + base64url(SHA-256(1952 raw public bytes)) | `ml-dsa-65:Vkda...` |
| ML-DSA-87 key id | `ml-dsa-87:` + base64url(SHA-256(2592 raw public bytes)) | `ml-dsa-87:Wleb...` |
| ML-DSA-65 secret | `ml-dsa-65-secret:` + base64url(32-byte seed) | `ml-dsa-65-secret:AAEC...` |
| ML-DSA-87 secret | `ml-dsa-87-secret:` + base64url(32-byte seed) | `ml-dsa-87-secret:AAEC...` |
| Ed25519 public key (legacy) | `ed25519:` + base64url(32 raw bytes) | `ed25519:A6EH...` |
| Ed25519 key id (legacy) | `ed25519:` + base64url(SHA-256(32 raw public bytes)) | `ed25519:Vkda...` |

A public key and a key id have the same string shape. Context decides which is
which:

- an envelope `kid` is a key id;
- a credential `key` field is a public key;
- a trust store maps key ids to public keys.

Implementations SHOULD NOT infer the role from the string alone. The secret
encodings use an explicit `-secret:` infix so a key file cannot be mistaken for
a public key.

## Key ids

```text
kid = "<alg>:" + base64url(SHA-256(public_key_raw_bytes))
```

The key id is a stable name for a key. It is not a secret. A verifier pins a
trust anchor out of band and looks up the public key by key id.

## Verification

A verifier performs these steps in order:

1. Validate the envelope shape and the signature field types.
2. Apply the algorithm policy. For a new object, accept only `ML-DSA-65` or
   `ML-DSA-87`. Accept `Ed25519` only under an explicit legacy policy. Reject
   everything else with `algorithm_not_allowed`.
3. Reject a non-empty `crit` list.
4. Resolve `kid` in the pinned trust store. Missing key: `untrusted_key`.
5. Reconstruct the signed bytes and verify the signature. Failure:
   `signature_invalid`.
6. Check `payload["type"] == payload_type`. Mismatch:
   `payload_type_mismatch`.
7. Return the payload to the type-specific verifier.

The type-specific verifier then checks the time window, bindings, and models.

## Trust anchors

A trust anchor is a key id and public key supplied out of band. Discovery does
not establish trust. A `/.well-known` document may advertise key ids, but a
verifier MUST NOT accept an advertised key as trusted without a local pin.

A trust store carries the algorithms it will accept. A store holding ML-DSA
keys MUST set `required_algs` to the ML-DSA set it expects. This blocks an
algorithm-confusion attempt in which an attacker swaps `alg` but reuses a key id.

Key rotation is a new key id. An old object remains verifiable while its key id
is still pinned and its time window is open. Removing a pin is a deliberate
trust decision.

## Algorithm agility and migration

`ML-DSA-65` and `ML-DSA-87` are separate `alg` values. A verifier rejects an
unknown algorithm and unknown critical extensions. It does not silently
downgrade.

There is no hybrid signature mode in v0.1. A migration from Ed25519 is a
re-issuance with an ML-DSA key, not a multi-signature envelope. Deployments that
need both during a transition pin both key types and use separate credentials.

## Denial codes

| Code | Cause |
|---|---|
| `envelope_invalid` | Shape, field type, or unknown field |
| `untrusted_key` | `kid` is not in the pinned trust store |
| `signature_invalid` | Signature does not verify |
| `algorithm_not_allowed` | `alg` is outside the verifier's policy |
| `payload_type_mismatch` | Payload `type` differs from the expected type |
| `unsupported_critical_extension` | `crit` is non-empty |

## Operational size

ML-DSA is larger than Ed25519. A signed envelope for a small payload is roughly
3.4 KB with ML-DSA-65 and 4.7 KB with ML-DSA-87. Registry snapshots and evidence
exports grow accordingly. This is a deliberate trade for post-quantum
signatures. Senders SHOULD stream or chunk large registries, and receivers
SHOULD set explicit body limits.

## Test vectors

`fixtures/keys.json` defines the fixed Ed25519 seeds, public keys, and key ids
used by the legacy verification vectors. `fixtures/pq.json` defines the
ML-DSA-65 and ML-DSA-87 vectors, including policy rejection, algorithm swap,
tampered payload, and untrusted key cases. ML-DSA signing is randomized, so
`pq.json` is a fixed snapshot; verification is deterministic.
