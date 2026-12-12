# 0006 — One distribution with internal modules

**Status:** Accepted
**Date:** 2026-12-11

## Context

The profile, core primitives, registry, authority, agent sidecar, gate,
evidence, attestation, connectors, CLI, and conformance runner are distinct
runtime concerns. The earlier plan used a uv workspace with one package per
concern. That made the standard look like a product suite and created release
and dependency overhead before the contract was stable.

A runtime trust boundary is a process, a key, and a contract. It is not a PyPI
distribution.

## Decision

Ship one Python distribution, `agent-trust`, with internal modules under
`src/agent_trust/`:

```text
src/agent_trust/
  core/  registry/  authority/  agent/  gate/
  evidence/  attest/  connect/  cli/  conformance/
```

- The dependency direction is `core <- runtime modules <- cli`.
- Runtime modules must not import each other. The contract test enforces this.
  They compose through protocols and the signed wire contract.
- The CLI may import all runtime modules because it is the composition surface.
- The conformance package depends only on `core` and the fixtures.
- A module may become a separate distribution later without changing the
  protocol. That is a packaging change, not a standard change.

## Consequences

- One lockfile, one build, one install, one conformance run.
- The standard reads as a standard, not a vendor product suite.
- Internal module boundaries are enforced by a contract test, not by packaging.
- A large distribution carries unused modules for some consumers; that is an
  acceptable cost for a reference implementation.

## Alternatives

- **Workspace of packages.** Rejected: fragmentation and overhead before the
  contract is stable.
- **A single flat module.** Rejected: it blurs the runtime trust boundaries.
