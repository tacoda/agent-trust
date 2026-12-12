# 02 — Envelope, keys, and Ed25519

## Signed bytes

A signature covers exactly:

```text
b"signet.v1." + payload_type_utf8 + b"\x00" + SCJ(payload)
```

- `payload_type` is a string such as `signet.credential.v1`.
- `SCJ(payload)` is the canonical bytes from [01-canonical-json.md](01-canonical-json.md).
- The payload MUST be a JSON object and MUST contain `"type"` equal to
  `payload_type`.

The envelope does not carry the payload type separately. The verifier is told
which type it expects. This prevents an envelope from being replayed as another
type.

## Envelope

```json
{
  "payload": { "type": "signet.credential.v1", "...": "..." },
  "sig": {
    "alg": "Ed25519",
    "kid": "ed25519:...",
    "value": "..."
  }
}
```

Rules:

- The envelope has exactly `payload` and `sig`. Unknown top-level fields are
  rejected.
- `sig` has `alg`, `kid`, `value`, and optional `crit`. Unknown fields are
  rejected.
- `alg` MUST be `Ed25519` in v0.1. An unknown algorithm is
  `algorithm_not_allowed`.
- `crit` MUST be absent or an empty array in v0.1. A non-empty list is
  `unsupported_critical_extension`.
- `value` is unpadded base64url of the 64-byte Ed25519 signature.
- `kid` is a key id, not a public key. See below.

## Key encodings

All binary values use base64url without `=` padding.

| Value | Encoding | Example shape |
|---|---|---|
| Public key | `ed25519:` + base64url(32 raw bytes) | `ed25519:A6EH...` |
| Private key seed | `ed25519-secret:` + base64url(32 raw bytes) | `ed25519-secret:AAEC...` |
| Key id | `ed25519:` + base64url(SHA-256(32 raw public bytes)) | `ed25519:Vkda...` |

The public-key and key-id strings have the same shape and length. Context
decides which is which:

- an envelope `kid` is a key id;
- a credential `key` field is a public key;
- a trust store maps key ids to public keys.

Implementations SHOULD NOT infer the role from the string alone.

The private key encoding is an RFC 8032 32-byte seed, not a PKCS#8 structure.
`ed25519-secret:` is distinct from `ed25519:` so a key file cannot be mistaken
for a public key.

## Key ids

```text
kid = "ed25519:" + base64url(SHA-256(public_key_raw_32_bytes))
```

The key id is a stable name for a key. It is not a secret. A verifier pins a
trust anchor out of band and looks up the public key by key id.

## Verification

A verifier performs these steps in order:

1. Validate the envelope shape and the signature field types.
2. Reject an algorithm other than `Ed25519`.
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

Key rotation is a new key id. An old credential remains verifiable while its key
id is still pinned and its time window is open. Removing a pin is a deliberate
trust decision.

## Algorithm agility

`ML-DSA-65` is the first planned additional `alg`. It is a new `alg` value, not
a new envelope format. A verifier rejects unknown algorithms and unknown
critical extensions. It does not silently downgrade.

## Denial codes

| Code | Cause |
|---|---|
| `envelope_invalid` | Shape, field type, or unknown field |
| `untrusted_key` | `kid` is not in the pinned trust store |
| `signature_invalid` | Signature does not verify |
| `algorithm_not_allowed` | `alg` is not `Ed25519` |
| `payload_type_mismatch` | Payload `type` differs from the expected type |
| `unsupported_critical_extension` | `crit` is non-empty |

## Test vectors

`fixtures/keys.json` defines fixed seeds, public keys, and key ids.
`fixtures/envelope.json` contains valid, tampered, unknown-key, wrong-type,
unknown-algorithm, and critical-extension cases.
