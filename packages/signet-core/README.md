# signet-core

The pure primitives shared by every Signet implementation:

- `canonical`: Signet Canonical JSON (SCJ) encoding and a strict parser.
- `crypto`: Ed25519 keys, key ids, trust stores, and the signed envelope.
- `scope`: capability grammar, coverage, subset attenuation, and effective scope.
- `merkle`: deterministic Merkle roots and inclusion proofs for snapshots.
- `models`: strict Pydantic models for entities and signed claims.
- `verify`: credential, grant, snapshot, proof, receipt, attestation, and
  delegation verification with stable deny reasons.

Core has no network, database, key store, or policy. A clock is passed into
every verifier.

```bash
uv add signet-core
```

```python
from signet import canonical, crypto, models, scope, verify
```
