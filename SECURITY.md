# Security

Agent Trust is a pre-release standard and reference implementation. Do not deploy it
as a production security boundary without the controls in
[`docs/security-audit.md`](docs/security-audit.md).

## Reporting

Report a vulnerability privately to the maintainer rather than in a public
issue. Include the affected version, the fixture or payload, and the expected
and actual verdict.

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
- Ed25519 is verification-only for legacy migration.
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
- Private key files are mode `0600`; the agent sidecar never returns its private
  key through its public API.

## Residual risks

The audit records the full list. The important ones for a deployment:

1. **Publisher signatures are opt-in in library defaults.** The CLI requires a
   publisher signature and pins the publisher key. A library deployment must set
   `require_publisher_signature=True` and pass a `publisher_store`.
2. **Evidence has no signed checkpoint or transparency anchor.** An attacker
   with write access to the evidence database can truncate the tail; the
   remaining receipts still verify. Add a signed checkpoint or an external
   anchor in production.
3. **Key custody in the CLI is local files.** The reference CLI stores keys as
   `0600` files in one state directory. Production must use an HSM, KMS,
   keychain, or separate processes.
4. **The local socket has no TLS.** Do not expose it to another user, a
   container network, or the network. Network transport requires TLS with peer
   authentication.
5. **The reference attestation adapter is a software signer.** A `hardware` or
   `platform` strength is a signed assertion by the adapter key, not proof of
   hardware. Replace it with a verifier rooted in the platform or hardware
   vendor for those strengths.
6. **The gate trusts the caller's input hash.** The policy enforcement point
   must compute the input hash from the actual action. If the agent can choose
   the hash independently of the bytes it sends, the receipt binds the wrong
   input.
7. **Policy context is not hashed into the receipt.** The receipt records the
   decision and obligations, not the full policy input. A deployment that needs
   replayable policy evidence should log a hash of the context and the PDP
   identity/version.
8. **Trust-anchor rotation is manual.** Pinning and unpinning are deliberate
   operations. There is no automated rotation metadata or revocation feed in
   v0.1.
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

- [ ] ML-DSA-65 or ML-DSA-87 keys for every new object; Ed25519 disabled.
- [ ] Separate keys and processes for authority, registry, gate, agent,
      publisher, attestation, and connectors.
- [ ] Keys in an HSM, KMS, keychain, or separate process.
- [ ] TLS with peer authentication for every network hop.
- [ ] Persistent gate state on durable storage.
- [ ] Issuer, registry, and publisher bindings configured per tenant or action.
- [ ] Definition publisher signature required and publisher key pinned.
- [ ] Attestation evidence required and rooted in a real measurement.
- [ ] Object-state connector configured for actions that need it.
- [ ] Receipts required and written to durable storage.
- [ ] Signed evidence checkpoint or external anchor configured.
- [ ] Policy context and PDP version recorded.
- [ ] Trust-anchor rotation and revocation runbook.
- [ ] Backup and restore tested for registry, gate state, and evidence.
