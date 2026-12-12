# 0012 — Agent Trust is proposed to the AAIF Identity & Trust working group

**Status:** Accepted
**Date:** 2026-12-12

## Context

Agent Trust defines verifiable authority, delegation, dynamic trust,
cross-domain trust, and permission flow across agent-to-agent interactions.
Identity is an input from an identity provider, not the product. The AAIF
Identity & Trust working group has the same scope. AAIF currently lists no
identity or trust project among its projects.

## Decision

- Position Agent Trust as the authority and trust layer for the AAIF ecosystem,
  not as a competing agent protocol or identity provider.
- Map Agent Trust to each AAIF project: MCP, A2A, Agent Skills, AGENTS.md, Open
  Responses, OpenEnv, OpenSandbox, Agent Router, agentgateway, and Goose.
- State explicitly that Agent Trust is not a gateway, protocol, model API, sandbox,
  certificate authority, identity provider, or discovery service.
- Publish the proposal in `docs/aaif/proposal.md` for working-group review.
- Keep the standard and documentation neutral. The reference implementation is
  a test aid.

## Consequences

- The proposal must address the WG's five priorities explicitly.
- The repository README and docs lead with the standard, not the reference
  product.
- The AAIF project mapping is a review surface, not a claim of adoption.
- A neutral home and licensing decision come after working-group feedback.
