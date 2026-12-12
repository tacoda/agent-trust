# Vectors

The fixed keys, canonical bytes, signed envelopes, Merkle roots, and expected
verdicts are the conformance fixtures. There is no second copy.

- `../fixtures/keys.json` — fixed Ed25519 seeds, public keys, and key ids (legacy).
- `../fixtures/pq.json` — fixed ML-DSA-65/87 envelopes and policy cases.
- `../fixtures/canonical.json` — AT-CJ accept and reject cases.
- `../fixtures/merkle.json` — roots and inclusion proofs.
- `../fixtures/*.json` — payload and verification cases.

An independent implementation reads these files, reconstructs the signed bytes,
and compares its verdicts. The legacy Ed25519 signatures are deterministic. The
ML-DSA signatures are randomized but fixed in the snapshot, so neither set
depends on the reference implementation at verification time.
