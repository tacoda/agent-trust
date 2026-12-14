# Agent Trust: Sandbox stage thesis

**Project:** Agent Trust
**Profile:** `agent-trust/v0.1` (public draft)
**Proposed AAIF stage:** Sandbox
**Date:** 2026-12-14

## 1. What the project is

Agent Trust is a proposed open standard for the trust decision an autonomous
agent faces at an action boundary. It answers four questions:

1. Which principal, account, definition, and instance is acting? An identity
   provider answers this part; Agent Trust consumes it.
2. What may the agent do *now*? Signed grants define scope, limits, expiry, and
   delegation.
3. Who authorized it? An authority signs credentials and grants; a registry
   signs versioned snapshots of current state.
4. Why should this verifier believe it? A gate verifies the chain, fails closed,
   and signs a receipt.

The repository contains the normative profile, JSON schemas, 141 conformance
cases, and a Python reference implementation. The standard is the product. The
reference implementation is a test and interoperability aid.

## 2. Who would use it

- **Agent platform and runtime teams** that need to bind a process key to a
  principal, account, definition, and instance without building a trust standard
  from scratch.
- **Tool and agent gateways** that decide whether one tool call is authorized
  now and must leave an auditable receipt.
- **Identity providers** that want a standard authority and delegation layer
  above their credential issuance, not a replacement for it.
- **Enterprises and auditors** that need portable evidence that an agent acted
  under valid authority at the action time.
- **AAIF protocol and project teams** (MCP, A2A, Agent Skills, Agent Router,
  agentgateway, Goose, and others) that need a shared object model for
  authority, delegation, current state, and receipts.

## 3. Why the project matters before broad adoption

AAIF's Identity & Trust working group lists five priorities: portable identity,
dynamic trust, delegation protocols, cross-domain identity, and permission flow
across agent-to-agent interactions. The ecosystem has strong identity providers
and strong transport protocols, but no shared, neutral object model for the
trust decision itself.

Without that layer, each gateway and runtime invents its own grant format,
freshness rule, revocation behavior, and audit receipt. That makes
cross-domain delegation and independent review expensive. Agent Trust provides
one contract that is small enough to implement and strict enough to test:

- signed objects with one canonical byte encoding and ML-DSA-65/ML-DSA-87 only;
- immutable credentials from an authority and mutable signed snapshots from a
  registry, kept separate;
- decidable scope subset and attenuation rules;
- an ordered, fail-closed gate with named denial codes;
- signed allow and deny receipts with an append-only evidence chain;
- conformance fixtures that let independent implementations agree on bytes and
  verdicts.

The repository already contains a working end-to-end implementation, a security
audit, and the conformance suite. The missing piece is external review and
independent implementation.

## 4. Early interest and adoption status

As of 2026-12-14, the project has no recorded external adopters and no
independent conformant implementation. The project does not claim any adoption
it cannot show.

The case for the project before adoption rests on three observable facts:

1. The working group's scope matches the project's scope directly.
2. AAIF currently lists no identity or trust project that supplies this layer.
3. The repository provides a complete, testable contract today: profile,
   schemas, 141 conformance cases, reference implementation, and security audit.

The project is seeking early external interest through the AAIF Identity &
Trust working group, public GitHub issues, and direct review by protocol and
gateway maintainers. Every conformance result or pilot will be recorded in
[`ADOPTERS.md`](../../ADOPTERS.md) only with the participant's consent.

## 5. What would justify Growth graduation

The project would ask for Growth when it can show:

- **Production adoption:** documented production use by at least two
  unaffiliated organizations.
- **Independent implementation:** at least one implementation outside the
  reference repository passes the conformance suite.
- **Multi-organization community:** named committers from at least two
  organizations and merged commits from at least two organizations over the
  prior six months.
- **Open governance in practice:** the committer-acceptance process in
  [GOVERNANCE.md](../../GOVERNANCE.md) has been used at least once.
- **A growth plan** accepted by an AAIF Technical Committee sponsor, including
  the project's definition of Impact graduation.
- **External security review** or an OpenSSF Best Practices badge review, plus a
  documented response to the residual risks in the
  [security audit](../security-audit.md).

[`ROADMAP.md`](../../ROADMAP.md) maps these goals to the next 6 to 12 months.

## 6. Why Sandbox is the right stage

Agent Trust is technically viable and has a complete public draft, but it does
not yet meet the Growth bar. It has one maintainer, no production adopter, and
no independent implementation. Sandbox gives the project neutral governance
early, while the object model and adoption patterns are still being reviewed.
The project accepts the Sandbox expectations: a six-month checkpoint, a plan to
apply for Growth within twelve months, and public status reporting.

## 7. Risks and mitigations

| Risk | Mitigation |
|---|---|
| Single maintainer | Recruit committers through public contributions; document the process in GOVERNANCE.md; make the single-maintainer exception explicit. |
| Scope too broad for adoption | Keep the core contract small; move optional profiles to separate draft documents; make conformance the entrance. |
| Cryptographic complexity | ML-DSA only; fixed fixtures; reference implementation and usage notes; no algorithm agility beyond ML-DSA-65/87. |
| Security claims outrun evidence | Publish the security audit, list residual risks, and require an external review before Growth. |
| Protocol projects do not integrate | Start with draft attachment profiles for MCP and A2A and ask the working group for owners. |
| Adoption evidence is thin | Record only verified results; use pilots and independent implementations as the first evidence. |
| Vendor capture | Public decisions, documented neutrality rule, plan to transfer assets to the Linux Foundation on admission. |

## 8. Request to AAIF

The project asks the Technical Committee and the Identity & Trust working group
to review the proposal in [`proposal.md`](proposal.md), confirm whether the
scope fits the working group, and advise on the open questions in that document.
The project is ready to present, answer questions in public, and revise the
profile from working-group feedback.
