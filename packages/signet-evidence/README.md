# signet-evidence

An append-only receipt log with a hash chain.

```python
from signet_evidence import EvidenceStore

store = EvidenceStore("evidence.db", gate_trust_store)
record = store.append(receipt_envelope, now=1_786_000_002)
report = store.verify()
bundle = store.export(now=1_786_000_003)
```

The store verifies the gate signature on append and on verification. It does not
make allow/deny decisions and holds no authority keys. Export produces a
self-contained receipt bundle; trust anchors stay with the auditor.
