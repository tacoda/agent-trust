# Design decisions

Durable decisions for the Signet profile and reference implementation. Each
record states the context, the decision, and the consequences. The research
space in `tacoda/agent-registries` holds the longer discussion and the product
direction.

| # | Decision | Status |
|---|---|---|
| [0001](0001-profile-and-reference-implementations.md) | Open profile plus reference implementations | Accepted |
| [0002](0002-canonical-json-ed25519.md) | Canonical JSON, Ed25519, algorithm-agile envelope | Accepted |
| [0003](0003-scope-grammar.md) | Capability scope grammar with decidable attenuation | Accepted |
| [0004](0004-signed-snapshots.md) | Signed snapshots with version and Merkle root | Accepted |
| [0005](0005-python-reference.md) | Python 3.11+ reference implementation | Accepted |
| [0006](0006-monorepo-until-split.md) | One monorepo until a product earns a split | Accepted |
| [0007](0007-distribution-name.md) | Repository `signet`, distribution `signetlib` | Proposed |
| [0008](0008-v01-scope.md) | What ships in v0.1 | Accepted |
| [0009](0009-unix-socket-adapter.md) | HTTP/JSON over a Unix socket for the local registry | Accepted |
| [0010](0010-gate-receipt-evidence.md) | Gate as a library; receipts signed by a separate gate key | Accepted |
| [0011](0011-attestation-evidence-and-connectors.md) | Signed attestation evidence; connectors hold target credentials | Accepted |

## Adding a decision

Add a numbered file with `Status`, `Date`, `Context`, `Decision`,
`Consequences`, and `Alternatives`. Do not rewrite an accepted decision. Supersede
it with a new number and link both ways.
