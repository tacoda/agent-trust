# 0011 — Attestation evidence is signed by an adapter key; connectors hold target credentials

**Status:** Accepted
**Date:** 2026-12-12

## Context

The authority and gate need to know what actually launched and what the target
object's current state is. Self-description is not evidence. The gate must not
hold target-system credentials, and the issuer must not decide the launch
strength for the launcher.

## Decision

- `signet-attest` produces signed `signet.attestation.v1` evidence with a
  definition digest, environment digest, instance, launcher, measurement time,
  and strength.
- An adapter has one strength. It cannot claim a stronger or weaker strength.
  Launcher, platform, and hardware adapters require a launcher id.
- The authority and gate pin the attestation keys they accept. The authority and
  gate enforce the minimum strength; Attest does not.
- The authority and gate compare the evidence definition digest with the current
  definition record and reject a mismatch.
- `signet-connect` routes an object ref to one connector and signs a
  short-lived `signet.object_state.v1` statement with a connect key.
- Connectors hold target-system credentials. The gate holds only the connect
  public key and verifies statements.
- A connector failure is an error, not a state. The gate denies actions that
  require object state when the connector is unavailable or the statement is
  stale.

## Consequences

- Launch evidence and object state are separate signed artifacts with separate
  keys.
- The gate remains free of launcher and target-system credentials.
- A missing or mismatched measurement is a denial.
- Platform and hardware adapters can be added without changing the gate or the
  evidence format.
- The reference connectors are synchronous; caching and async connectors are a
  later optimization.
