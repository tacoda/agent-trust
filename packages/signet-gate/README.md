# signet-gate

Decides one action against a credential, a proof, a fresh signed snapshot, the
delegation chain, attestation, object state, and policy. It emits a signed
receipt for every allow and deny.

```python
from signet_gate import Gate, GateConfig

gate = Gate(
    registry,
    authority_store=authority_trust_store,
    registry_store=registry_trust_store,
    key=gate_key,
    config=GateConfig(gate_id="gate:acme"),
    evidence=evidence_store,
)
decision = gate.authorize(
    credential=credential_envelope,
    proof=proof_envelope,
    request={
        "action": "github.issue.read",
        "resource": "repo:acme/widgets",
        "input_hash": "sha256:...",
    },
    now=1_786_000_002,
)
```

The gate fails closed. It does not issue credentials, own the directory, or
store evidence long-term. Receipts are appended through an `EvidenceSink`
protocol so the gate does not import the evidence package.
