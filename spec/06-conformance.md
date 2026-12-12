# 06 — Conformance

Conformance is a set of fixed bytes and expected verdicts. An implementation
that produces the expected results is interoperable, even if it shares no code
with the reference implementation.

## Layout

```text
spec/fixtures/
  keys.json          fixed seeds, public keys, and key ids
  canonical.json     AT-CJ accept/reject cases
  scope.json         coverage, matching, subset, effective scope
  merkle.json        roots and inclusion proofs
  envelope.json      signature, type, algorithm, critical extension
  pq.json            ML-DSA-65/87 signature, policy, publisher, hardware-quote, and anchor-set cases
  credential.json    time window, trust, model
  snapshot.json      freshness, rollback, equivocation, Merkle
  proof.json         binding, key, lifetime
  delegation.json    chain, scope, depth, expiry, budget
  receipt.json       gate signature, time, staleness
  object-state.json  target state statements
  attestation.json   strength minimum
  entity.json        entity discrimination and hashing
```

`keys.json` is not a case file. Every other `*.json` file contains a `suite`
string and a `cases` array. The suite string is `agent-trust/v0.1`.

## Fixed keys

`keys.json`:

```json
{
  "suite": "agent-trust/v0.1",
  "keys": {
    "issuer": {
      "seed": "000102...",
      "public_key": "ml-dsa-65:...",
      "kid": "ml-dsa-65:..."
    }
  }
}
```

The seed is a 32-byte ML-DSA seed in lowercase hex. The runner derives the
ML-DSA-65 key pair and checks the published public key and key id. The vectors in
`pq.json` carry their public keys directly in each case. The keys are public test
material. Never use them outside tests.

## Case shape

```json
{
  "id": "credential/expired",
  "kind": "credential.verify",
  "envelope": { "payload": {}, "sig": {} },
  "trust": ["issuer"],
  "now": 1786000900,
  "expected": {"error": "credential_expired"}
}
```

- `id` is unique and stable. Prefix by area.
- `kind` selects the evaluator.
- `expected` is a literal value, `{"ok": true}`, or `{"error": "code"}`.
- `expect_error` is an alternative for value-shaped kinds that raise.
- `trust` names one or more keys from `keys.json`.
- `trust_keys` is an alternative that carries public key strings directly. It is
  used by `pq.json`, where ML-DSA public keys are too large for the shared key
  map.
- `definition` is a full definition record for `definition.publisher_verify`.
  If no trust fields are given, the embedded publisher key is used; a pinned
  trust store requires a specific publisher.
- `hardware_quote.verify` checks a vendor-signed quote, its minimum strength, and
  optional definition, instance, and nonce bindings.
- `trust_anchor_set.verify` checks a signed rotation set and its issuer.
- `required_algs` restricts the verifier's accepted algorithms. Use it to prove
  that an otherwise valid signature is rejected under the deployment policy.
- `now` is an integer epoch second. The runner never reads the wall clock.

For verify kinds, a raised `AgentTrustError` with the expected `reason` is a pass.
An unexpected exception is a failure with the exception text.

## Kinds

| Kind | Fields | Result |
|---|---|---|
| `canonical.encode` | `value` | AT-CJ string |
| `canonical.decode` | `input` | parsed value |
| `canonical.reencode` | `input` | canonical string |
| `canonical.is_canonical` | `input` | boolean |
| `models.entity_hash` | `value` | digest |
| `models.credential_hash` | `value` | digest |
| `scope.covers` | `parent`, `child` | boolean |
| `scope.matches` | `capability`, `action`, `resource` | boolean |
| `scope.subset` | `parent`, `child` | boolean |
| `scope.effective` | `signed`, optional `registry`, `ceiling` | scope object |
| `merkle.root` | `leaves` | digest |
| `merkle.proof` | `leaves`, `index` | step list |
| `merkle.verify` | `leaf`, `proof`, `root` | boolean |
| `envelope.verify` | `envelope`, `payload_type`, `trust` or `trust_keys`, optional `required_algs` | `{"ok": true}` |
| `definition.publisher_verify` | `definition`, optional `trust` or `trust_keys`, optional `required_algs` | `{"ok": true}` |
| `hardware_quote.verify` | `envelope`, `minimum`, optional `trust`/`trust_keys`, `now`, `max_age`, `definition_digest`, `instance`, `nonce` | `{"ok": true}` |
| `trust_anchor_set.verify` | `envelope`, optional `trust`/`trust_keys`, `now`, optional `issuer` | `{"ok": true}` |
| `credential.verify` | `envelope`, `trust`, `now`, optional `skew` | `{"ok": true}` |
| `grant.verify` | same | `{"ok": true}` |
| `snapshot.verify` | `envelope`, `trust`, `now`, optional `last_seen`, `min_version`, `max_age`, `max_ttl` | `{"ok": true}` |
| `proof.verify` | `envelope`, `credential`, `request`, `now`, optional `skew`, `max_ttl` | `{"ok": true}` |
| `receipt.verify` | `envelope`, `trust`, `now`, optional `max_age` | `{"ok": true}` |
| `object_state.verify` | `envelope`, `trust`, `now` | `{"ok": true}` |
| `attestation.verify` | `envelope`, `trust`, `minimum`, optional `now` | `{"ok": true}` |
| `delegation.verify` | `parent`, `child`, optional `now` | `{"ok": true}` |
| `entity.parse` | `value` | `{"kind", "id"}` |

Capability values may be objects or compact `action@resource` strings.

## Running

```bash
uv run agent-trust-conformance run
uv run agent-trust-conformance run --case 'snapshot/*'
uv run agent-trust-conformance run --json
uv run agent-trust-conformance list
```

Exit codes:

- `0`: every selected case passed.
- `1`: at least one case failed.
- `2`: usage or fixture error.

The runner finds fixtures in this order: `AGENT_TRUST_FIXTURES`, the current
directory's `spec/fixtures`, a source-tree ancestor's `spec/fixtures`, then the
packaged fixture directory.

## Second implementation

A second implementation reads the same fixtures. It needs:

1. a strict AT-CJ encoder and parser;
2. an ML-DSA-65 and ML-DSA-87 verifier;
3. the payload models, including the definition publisher and hardware-quote
   payloads;
4. the scope and Merkle rules;
5. definition publisher signature verification;
6. hardware-quote verification;
7. a clock supplied by the runner.

It does not need the Python package, the registry, or the network. If it passes
the fixtures and produces the same denial codes, it conforms to the byte-level
contract.

ML-DSA signatures are randomized, so the fixture files are fixed snapshots of
valid signatures. Verification does not depend on the reference implementation.
Re-running either generator produces new valid signatures and a new snapshot.

## Adding a case

1. Add the case to the smallest relevant fixture file.
2. Give it a stable `id`.
3. State the expected value or denial code.
4. Regenerate with `uv run python scripts/gen_fixtures.py` for the base
   payload cases, or `scripts/gen_pq_fixtures.py` for the policy, publisher,
   and hardware-quote cases.
5. Run the full suite and the property tests.

A new case that an existing implementation fails is either a bug in the
implementation or a profile change. The conformance suite is the arbiter.
