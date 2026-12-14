# Agent Trust profile v0.1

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

- Agent Trust Canonical JSON (AT-CJ) and the signed envelope.
- The ML-DSA-65/ML-DSA-87 signature profile. No other algorithm is supported.
- The definition publisher signature and its pinned-key policy.
- The hardware quote payload and its vendor-root verification.
- Signed trust-anchor rotation metadata and its active-key rules.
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
| [02-envelope.md](02-envelope.md) | Envelope, ML-DSA, key ids, trust anchors |
| [03-scope.md](03-scope.md) | Capability grammar, coverage, attenuation |
| [04-snapshots.md](04-snapshots.md) | Signed registry snapshots, Merkle trees, freshness |
| [05-verification.md](05-verification.md) | Ordered checks and denial codes |
| [06-conformance.md](06-conformance.md) | Fixture format and the executable contract |

Fixed keys, signed envelopes, and expected verdicts live in
[`fixtures/`](fixtures/). There is no second copy of the vectors. The fixtures
are the vectors.

## Versioning

- The profile version is `agent-trust/v0.1`.
- Signed payload types carry their own version, for example
  `agent-trust.credential.v1`.
- A breaking change is a new payload type or a new profile version. It is never
  a silent field change inside an existing type.
- Additive fields travel in `ext`. Unknown fields in a signed payload are covered
  by the signature. Unknown `crit` entries are rejected.

## Algorithm policy

- New credentials, grants, snapshots, receipts, attestations, and object-state
  records MUST use `ML-DSA-65` or `ML-DSA-87`.
- `ML-DSA-65` is the default. `ML-DSA-87` is for high-assurance and CNSA 2.0
  profiles.
- No other signature algorithm is supported. RSA, hybrid signatures, and
  multi-key keyset envelopes are not part of `agent-trust/v0.1`.

## Changing the profile

Read [CONTRIBUTING.md](CONTRIBUTING.md) before proposing a specification change.
Editorial fixes use a pull request. Additive changes need a public issue,
specification and schema updates, and a conformance case. Breaking changes need
a new profile version or payload type and a decision record.

## Conformance

An implementation conforms to `agent-trust/v0.1` when it can run the cases in
`fixtures/` and produce the expected verdicts and values.

```bash
uv run agent-trust-conformance run
uv run agent-trust-conformance run --json
```

The reference implementation in [`src/agent_trust`](../src/agent_trust) passes all
cases. A second implementation does not need to use this code; it needs to
agree on the bytes and the verdicts.

## Non-goals

- A general policy engine. The gate passes verified claims to an external PDP.
- A certificate authority. The authority is a credential service over a signer.
- A launcher. Attestation adapters measure what a launcher started.
- A global authority registry. Authority data is organization-specific.
- A model-alignment or prompt-injection detector. The credential binds the
  definition, not the output.
- A human identity provider. The principal comes from the organization's IdP.

## Relationship to AAIF

Agent Trust is proposed as the authority and dynamic-trust layer for the AAIF
Identity & Trust working group. Identity is an input from an identity provider;
Agent Trust does not replace the identity provider. It supplies the signed object
model that AAIF protocols and runtimes can carry:

- a portable identity credential as input;
- a delegated grant with decidable attenuation;
- a signed registry snapshot with freshness and rollback rules;
- a gate decision and a signed receipt.

See [`docs/aaif/proposal.md`](../docs/aaif/proposal.md).
