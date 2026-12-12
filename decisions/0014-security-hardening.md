# 0014 — Security hardening for the reference implementation

**Status:** Accepted
**Date:** 2026-12-12

## Context

The first reference implementation proved the chain, but several controls were
deployment notes rather than code: evidence truncation, plaintext local keys,
network transport, caller-owned input hashes, and hardware attestation.

## Decision

- Add signed evidence checkpoints. `EvidenceStore.signed_checkpoint` signs the
  head with the gate key; `verify.checkpoint` verifies it; `EvidenceStore.verify`
  and `verify_bundle` compare it to the chain. An external anchor is a
  deployment hook.
- Add the `KeyCustody` protocol and `CustodySigner`. Add encrypted local key
  files (`agent-trust-key.v1`) with scrypt and AES-256-GCM. HSM, KMS, and
  keychain adapters implement the same protocol.
- Add TLS server and client adapters for the registry. TLS 1.2 or later is
  required; the CA is pinned; client certificates are optional. The Unix socket
  remains a local-only adapter.
- Add `PolicyEnforcementPoint`, which computes the input hash from real bytes
  before calling the gate. The deployment must run it outside the agent's write
  scope.
- Add `HardwareQuotePayload` and `verify.hardware_quote`. A vendor root signs the
  definition, instance, nonce, and measurement; the gate verifies it against a
  pinned vendor root. A command-backed quote verifier supports a vendor-specific
  TPM, Secure Enclave, or cloud parser.
- Add `CommandCustody` for command-backed signing and `CommandCheckpointAnchor`
  for external checkpoint publication. Both are deployment adapters.
- Add `AnchorEntry`, `TrustAnchorSetPayload`, `verify.trust_anchor_set`, and
  `core.anchors.trust_store` for signed rotation, expiry, successor, and
  revocation metadata.

## Consequences

- The reference implementation covers the high-value gaps that can be expressed
  in code.
- HSM/KMS custody, external evidence anchoring, and vendor quote parsing remain
  deployment work; command-backed adapters are available for each.
- The audit, test suite, and conformance fixtures now cover checkpoint, custody,
  TLS, PEP, and hardware-quote behavior where applicable.
