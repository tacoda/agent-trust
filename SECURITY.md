# Security

Agent Trust is a pre-release standard and reference implementation. Do not deploy it
as a production security boundary without the controls in
[`docs/security-audit.md`](docs/security-audit.md).

## Reporting

Report a vulnerability privately. Do not open a public issue.

- GitHub private vulnerability reporting:
  <https://github.com/tacoda/agent-trust/security/advisories/new>
- Email: tacoda@hey.com

Include the affected version or commit, the profile version, the payload or
fixture, the expected verdict, and the actual verdict. A reproducer or a
conformance case is helpful.

The maintainer aims to acknowledge a report within 5 business days, confirm or
reject the issue, and coordinate a fix and disclosure window with the reporter.
Please allow time for a fix before public disclosure. Security fixes follow
[`RELEASING.md`](RELEASING.md).

## Supported versions

Agent Trust is a pre-release public draft. The current `0.1.x` line is the only
line that receives fixes. There is no LTS or production support commitment yet.

## Scope

The profile covers identity, authority, enforcement, and evidence. It does not
cover:

- model alignment or prompt injection;
- the security of the host that runs the verifier;
- the honesty of the registry operator;
- the correctness of a policy decision;
- the security of an external certificate authority, KMS, or HSM;
- the security of a target system's connector credentials.

## Implemented controls

- New objects use ML-DSA-65 or ML-DSA-87.
- No RSA, hybrid, or keyset envelopes.
- Trust stores carry the algorithms they accept.
- Proof nonces and last-seen snapshot versions and roots persist across restarts.
- A newer snapshot cannot be replaced by an older one; a different root at the
  same version is an equivocation denial.
- The gate requires a signed grant by default.
- The CLI requires a definition publisher signature and pins the publisher key.
- The CLI sets an issuer binding and a registry binding.
- The CLI requires attestation evidence at the authority and gate.
- The evidence store verifies the gate signature and expected gate id.
- Receipt appends are serialized in a transaction, so two writers cannot fork
  the chain.
- The gate fails closed at every step.
- The object-state and policy adapters are protocols. A missing connector or
  receipt sink is a denial, not a bypass.
- The local Unix socket is mode `0600`.
- Private key files are mode `0600`; encrypted `agent-trust-key.v1` files are
  available with a passphrase, and the agent sidecar never returns its private
  key through its public API.
- The registry has a TLS/mTLS network adapter with a pinned CA.
- Evidence checkpoints can be signed and verified against the local chain.
- `PolicyEnforcementPoint` computes the input hash from real bytes.
- Vendor-signed hardware quotes can be verified against a pinned vendor root.

## Residual risks

The audit records the full list. The important ones for a deployment:

1. **Publisher signatures are opt-in in library defaults.** The CLI requires a
   publisher signature and pins the publisher key. A library deployment must set
   `require_publisher_signature=True` and pass a `publisher_store`.
2. **Evidence is not externally anchored by default.** Signed checkpoints detect
   truncation, but an attacker who can delete both the log and the checkpoint
   needs an external anchor. Publish checkpoints to a transparency log or a
   customer audit system in production.
3. **Key custody is local by default.** Encrypted key files and the `KeyCustody`
   interface are available, but production must use an HSM, KMS, keychain, or
   separate processes.
4. **The local Unix socket has no TLS.** A TLS/mTLS network adapter exists; the
   Unix socket must remain local-only.
5. **A real vendor quote parser is still required.** The gate verifies vendor
   quotes against a pinned root, but a TPM, Secure Enclave, or cloud vendor
   adapter must parse and validate the actual quote format.
6. **The deployment must use the PEP.** `PolicyEnforcementPoint` computes the
   input hash from real bytes, but the gate cannot prove which process built the
   request. Run the PEP outside the agent's write scope.
7. **Policy context is not hashed into the receipt.** The receipt records the
   decision and obligations, not the full policy input. A deployment that needs
   replayable policy evidence should log a hash of the context and the PDP
   identity/version.
8. **Trust-anchor rotation still needs an operator runbook.** Signed anchor
   sets record active, expiring, revoked, and successor keys. The operator still
   decides the overlap windows, publishes the sets, and revokes keys.
9. **The hash profile is SHA-256.** ML-DSA-87 and CNSA 2.0 deployments may
   require SHA-384 or SHA-512 for hashes. That is a v0.2 profile decision.
10. **The reference connectors are synchronous and best-effort.** A connector
    outage denies, but there is no caching or retry policy in v0.1.

## Deployment assumptions

- The verifier runs outside the agent's write scope.
- Trust anchors are pinned out of band.
- Keys are not stored in the agent's filesystem or environment.
- Registry, authority, gate, publisher, attestation, and connector keys are
  separate and pinned.
- The gate has no inbound write path from the agent.
- The evidence log is append-only and has an external anchor.
- A missing dependency, receipt sink, or connector is a denial, not a bypass.
- The policy enforcement point computes the action, resource, and input hash
  from the real request.

If the agent runs as the same OS user as the verifier and key store, nothing is
outside the agent. The profile cannot fix that deployment.

## Secure deployment checklist

- [ ] ML-DSA-65 or ML-DSA-87 keys for every new object; no other algorithm.
- [ ] Separate keys and processes for authority, registry, gate, agent,
      publisher, attestation, and connectors.
- [ ] Keys in an HSM, KMS, keychain, or separate process.
- [ ] TLS with peer authentication for every network hop.
- [ ] Persistent gate state on durable storage.
- [ ] Issuer, registry, and publisher bindings configured per tenant or action.
- [ ] Definition publisher signature required and publisher key pinned.
- [ ] Attestation evidence required and rooted in a real measurement.
- [ ] Hardware quotes verified by a vendor-specific parser.
- [ ] Object-state connector configured for actions that need it.
- [ ] Receipts required and written to durable storage.
- [ ] Signed evidence checkpoint published to an external anchor.
- [ ] Policy enforcement point computes the input hash outside the agent.
- [ ] Policy context and PDP version recorded.
- [ ] Trust-anchor rotation and revocation runbook.
- [ ] Backup and restore tested for registry, gate state, and evidence.
