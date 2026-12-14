# Design decisions

Durable decisions for the Agent Trust standard and reference implementation. Each
record states the context, the decision, and the consequences.

| # | Decision | Status |
|---|---|---|
| [0001](0001-profile-and-reference-implementations.md) | Open standard plus reference implementation | Accepted |
| [0002](0002-canonical-json-ml-dsa.md) | Canonical JSON and ML-DSA | Accepted |
| [0003](0003-scope-grammar.md) | Capability scope grammar with decidable attenuation | Accepted |
| [0004](0004-signed-snapshots.md) | Signed snapshots with version and Merkle root | Accepted |
| [0005](0005-python-reference.md) | Python 3.11+ reference implementation | Accepted |
| [0006](0006-single-distribution.md) | One distribution with internal modules | Accepted |
| [0007](0007-distribution-name.md) | Repository `agent-trust`, distribution `agent-trust` | Accepted |
| [0008](0008-v01-scope.md) | What ships in v0.1 | Accepted |
| [0009](0009-unix-socket-adapter.md) | HTTP/JSON over a Unix socket for the local registry | Accepted |
| [0010](0010-gate-receipt-evidence.md) | Gate as a library; receipts signed by a separate gate key | Accepted |
| [0011](0011-attestation-evidence-and-connectors.md) | Attestation evidence and connectors | Accepted |
| [0012](0012-aaif-identity-and-trust.md) | Proposed to the AAIF Identity & Trust working group | Accepted |
| [0013](0013-security-defaults.md) | Security defaults are strict and fail closed | Accepted |
| [0014](0014-security-hardening.md) | Evidence checkpoints, encrypted keys, TLS, PEP, and hardware quotes | Accepted |
| [0015](0015-aaif-submission-readiness.md) | AAIF submission readiness and open governance | Accepted |

## Adding a decision

Add a numbered file with `Status`, `Date`, `Context`, `Decision`,
`Consequences`, and `Alternatives`. Do not rewrite an accepted decision.
Supersede it with a new number and link both ways.
