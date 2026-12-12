# Signet profile v0.1

Status: pre-release. This is the normative profile for delegated agent
authority. It defines the bytes, the payload shapes, the verification order, and
the denial vocabulary that independent implementations must agree on.

The key words MUST, MUST NOT, SHOULD, SHOULD NOT, and MAY are used as described
in RFC 2119.

## The problem this profile solves

A signature proves origin. It does not prove current truth.

An agent can hold a valid credential while the account it names is suspended,
the grant it carries has been narrowed, the target object has been revoked, or
the registry has moved to a newer version. The profile separates:

- an **immutable credential**, which answers who holds a key and what was true
  when the authority signed;
- a **mutable directory**, which answers who owns what and what is true now;
- a **gate**, which decides one action against both, and fails closed;
- a **receipt**, which records the decision and the evidence used.

A certificate authority cannot be the mutable directory. Its signed fields are
immutable by design. Revoke-and-reissue is correct CA behavior; it is not a
directory.

## What is normative

- Signet Canonical JSON (SCJ) and the signed envelope.
- The payload schemas in `schemas/`.
- The capability scope grammar and attenuation rules.
- Signed snapshot freshness, version, and Merkle rules.
- The verification order and denial codes.
- The conformance fixtures and their expected verdicts.

## What is implementation

- Storage engine, database schema, and migrations.
- HTTP paths, CLI syntax, and configuration format.
- Key custody, HSM/KMS choice, and deployment topology.
- Policy engine choice.
- UI, dashboards, telemetry, and hosted services.

## Read in this order

| Document | Covers |
|---|---|
| [01-canonical-json.md](01-canonical-json.md) | One byte representation for signed payloads |
| [02-envelope.md](02-envelope.md) | Envelope, Ed25519, key ids, trust anchors |
| [03-scope.md](03-scope.md) | Capability grammar, coverage, attenuation |
| [04-snapshots.md](04-snapshots.md) | Signed registry snapshots, Merkle trees, freshness |
| [05-verification.md](05-verification.md) | Ordered checks and denial codes |
| [06-conformance.md](06-conformance.md) | Fixture format and the executable contract |

Fixed keys, signed envelopes, and expected verdicts live in
[`fixtures/`](fixtures/). There is no second copy of the vectors. The fixtures
are the vectors.

## Versioning

- The profile version is `signet/v0.1`.
- Signed payload types carry their own version, for example
  `signet.credential.v1`.
- A breaking change is a new payload type or a new profile version. It is never
  a silent field change inside an existing type.
- Additive fields travel in `ext`. Unknown fields in a signed payload are covered
  by the signature. Unknown `crit` entries are rejected.

## Conformance

An implementation conforms to `signet/v0.1` when it can run the cases in
`fixtures/` and produce the expected verdicts and values.

```bash
uv run signet-conformance run
uv run signet-conformance run --json
```

The reference implementation in `packages/signet-core` passes all cases. A
second implementation does not need to use this code; it needs to agree on the
bytes and the verdicts.

## Non-goals

- A general policy engine. The gate passes verified claims to an external PDP.
- A certificate authority. The authority is a credential service over a signer.
- A launcher. Attestation adapters measure what a launcher started.
- A global authority registry. Authority data is organization-specific.
- A model-alignment or prompt-injection detector. Identity binds the definition,
  not the output.
- A human identity provider. The principal comes from the organization's IdP.
