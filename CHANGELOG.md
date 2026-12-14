# Changelog

All notable changes to Agent Trust are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). The package version and
the profile version are separate; see [`RELEASING.md`](RELEASING.md).

## [Unreleased]

### Added

- Project governance, maintainer list, code of conduct, roadmap, adoption
  tracking, dependency inventory, release process, and AAIF submission package.
- Public issue templates, pull request template, and code owners.
- Project website and GitHub Pages workflow.

## [0.1.0] - 2026-12-12

Initial public draft of the `agent-trust/v0.1` profile and reference
implementation.

### Added

- Agent Trust Canonical JSON (AT-CJ) and signed envelopes with ML-DSA-65 and
  ML-DSA-87 signatures only.
- Five-layer model: principal, account, definition, instance, and grant.
- Authority issuance of signed credentials and grants; registry snapshots with
  version, freshness, rollback, and equivocation rules; Merkle inclusion proofs.
- Proof of possession bound to action, resource, input hash, and credential.
- Capability scope grammar with coverage, subset, and attenuation rules.
- Delegation chains with expiry, depth, budget, `delegable_to`, and cascade
  revocation.
- Ordered, fail-closed gate with persistent nonce and snapshot state.
- Publisher-signed definitions with a pinned publisher key.
- Attestation evidence, vendor-signed hardware quote verification, and
  object-state connectors.
- Signed allow and deny receipts, append-only hash chain, signed checkpoints,
  and export.
- Encrypted local key files, key custody interface, Unix-socket registry, and
  TLS/mTLS registry adapter.
- Signed trust-anchor rotation sets.
- Python reference implementation, CLI demo, conformance runner, 141 conformance
  cases, JSON schemas, security audit, and AAIF proposal.
