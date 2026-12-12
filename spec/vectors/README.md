# Vectors

The fixed keys, canonical bytes, signed envelopes, Merkle roots, and expected
verdicts are the conformance fixtures. There is no second copy.

- `../fixtures/keys.json` — fixed Ed25519 seeds, public keys, and key ids.
- `../fixtures/canonical.json` — SCJ accept and reject cases.
- `../fixtures/merkle.json` — roots and inclusion proofs.
- `../fixtures/*.json` — payload and verification cases.

An independent implementation reads these files, reconstructs the signed bytes,
and compares its verdicts. The deterministic Ed25519 signatures mean the
vectors do not depend on the reference implementation at verification time.
