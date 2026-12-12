# 06 — Conformance

Conformance is a set of fixed bytes and expected verdicts. An implementation
that produces the expected results is interoperable, even if it shares no code
with the reference implementation.

## Layout

```text
spec/fixtures/
  keys.json          fixed seeds, public keys, and key ids
  canonical.json     SCJ accept/reject cases
  scope.json         coverage, matching, subset, effective scope
  merkle.json        roots and inclusion proofs
  envelope.json      signature, type, algorithm, critical extension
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
string and a `cases` array. The suite string is `signet/v0.1`.

## Fixed keys

`keys.json`:

```json
{
  "suite": "signet/v0.1",
  "keys": {
    "issuer": {
      "seed": "000102...",
      "public_key": "ed25519:...",
      "kid": "ed25519:..."
    }
  }
}
```

The seed is a 32-byte RFC 8032 seed in lowercase hex. The runner derives the key
pair and checks the published public key and key id. The keys are public test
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
- `now` is an integer epoch second. The runner never reads the wall clock.

For verify kinds, a raised `SignetError` with the expected `reason` is a pass.
An unexpected exception is a failure with the exception text.

## Kinds

| Kind | Fields | Result |
|---|---|---|
| `canonical.encode` | `value` | SCJ string |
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
| `envelope.verify` | `envelope`, `payload_type`, `trust` | `{"ok": true}` |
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
uv run signet-conformance run
uv run signet-conformance run --case 'snapshot/*'
uv run signet-conformance run --json
uv run signet-conformance list
```

Exit codes:

- `0`: every selected case passed.
- `1`: at least one case failed.
- `2`: usage or fixture error.

The runner finds fixtures in this order: `SIGNET_FIXTURES`, the current
directory's `spec/fixtures`, a source-tree ancestor's `spec/fixtures`, then the
packaged fixture directory.

## Second implementation

A second implementation reads the same fixtures. It needs:

1. a strict SCJ encoder and parser;
2. an Ed25519 verifier;
3. the payload models;
4. the scope and Merkle rules;
5. a clock supplied by the runner.

It does not need the Python package, the registry, or the network. If it passes
the fixtures and produces the same denial codes, it conforms to the byte-level
contract.

The signatures are deterministic Ed25519 values over fixed bytes. They do not
depend on the reference implementation at verification time.

## Adding a case

1. Add the case to the smallest relevant fixture file.
2. Give it a stable `id`.
3. State the expected value or denial code.
4. Regenerate with `uv run python scripts/gen_fixtures.py` if the case needs a
   signature.
5. Run the full suite and the property tests.

A new case that an existing implementation fails is either a bug in the
implementation or a profile change. The conformance suite is the arbiter.
