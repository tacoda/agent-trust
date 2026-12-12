# 0011 — Attestation evidence and connectors

**Status:** Accepted
**Date:** 2026-12-12
**Updated:** 2026-12-12 to state the adapter limitation.

## Context

The authority and gate need to know what actually launched and what the target
object's current state is. Self-description is not evidence. The gate must not
hold target-system credentials, and the issuer must not decide the launch
strength for the launcher.

## Decision

- `agent_trust.attest` produces signed `agent-trust.attestation.v1` evidence with a
  definition digest, environment digest, instance, launcher, measurement time,
  and strength.
- An adapter has one strength. It cannot claim a stronger or weaker strength.
  Launcher, platform, and hardware adapters require a launcher id.
- The authority and gate pin the attestation keys they accept. The authority and
  gate enforce the minimum strength; attestation does not.
- The authority and gate compare the evidence definition digest with the current
  definition record and reject a mismatch.
- `agent_trust.connect` routes an object ref to one connector and signs a
  short-lived `agent-trust.object_state.v1` statement with a connect key.
- Connectors hold target-system credentials. The gate holds only the connect
  public key and verifies statements.
- A connector failure is an error, not a state. The gate denies actions that
  require object state when the connector is unavailable or the statement is
  stale.

## Limitation

The reference `AttestationAdapter` is a software signer. Its `strength` value is
a signed assertion by the adapter key, not proof of hardware. A deployment that
claims `hardware` or `platform` strength MUST replace the adapter with a real
verifier rooted in the platform or hardware vendor and pin that root. The
reference adapter is suitable for `self` and `launcher` evidence where the
launcher is the trusted measurement point.

## Consequences

- Launch evidence and object state are separate signed artifacts with separate
  keys.
- The gate remains free of launcher and target-system credentials.
- A missing or mismatched measurement is a denial.
- A real hardware root is a deployment extension, not a format change.
- The reference connectors are synchronous; caching and async connectors are a
  later optimization.
