# Roadmap

**Last updated:** 2026-12-14
**Current profile:** `agent-trust/v0.1`, public draft

This roadmap is a plan, not a promise. It focuses on the next 6 to 12 months and
on the evidence AAIF asks for at Sandbox and Growth stages. Progress is tracked
in GitHub issues and updated here. The first priority is external review and
independent implementation, not more features.

## Now: v0.1 public draft

Included and working:

- `agent-trust/v0.1` profile, JSON schemas, and 141 conformance cases.
- Python reference implementation, CLI, security audit, and AAIF proposal.
- ML-DSA-65/ML-DSA-87 only, persistent gate state, signed grants, publisher
  signatures, hardware quote verification, evidence checkpoints, encrypted key
  files, TLS/mTLS registry adapter, and trust-anchor rotation sets.
- CI on Python 3.11 and 3.12: format, lint, tests, conformance, both demos, and
  package build.

Open gaps:

- No independent implementation has passed the conformance suite yet.
- No external production adopter has been recorded yet.
- One maintainer. The project needs committers from other organizations.
- Specification open questions in
  [`docs/aaif/proposal.md`](docs/aaif/proposal.md) need working-group input.

## Next 0 to 3 months (Q1 2027)

- Submit the AAIF project proposal for Sandbox review and respond to Technical
  Committee questions in public.
- Recruit reviewers and at least one independent implementation. Record every
  conformance result in [ADOPTERS.md](ADOPTERS.md).
- Publish and keep current the project website under `site/`, and make contribution paths easy to find.
- Release `0.1.x` reference fixes through the tag release workflow.
- Start a v0.2 draft for:
  - publisher signature required by default in library APIs;
  - operator runbook for trust-anchor rotation;
  - resource-name normalization rules;
  - receipt policy-context binding;
  - SHA-384/high-assurance profile option.

## Next 3 to 6 months (Q2 2027)

- Freeze the `agent-trust/v0.2` draft scope after public comment and add
  conformance cases for every accepted change.
- Add draft attachment profiles for at least two AAIF projects, starting with
  MCP tool calls and A2A delegation.
- Run at least two external pilot integrations and collect structured feedback.
- Add one or more committers from outside the founding maintainer's
  organization through the process in [GOVERNANCE.md](GOVERNANCE.md).
- Publish a conformance report format so implementers can share reproducible
  results without relying on the reference code.

## Next 6 to 12 months (Q3 to Q4 2027)

- Demonstrate production use by at least two unaffiliated organizations, with
  public evidence where the adopters agree.
- Show commits from at least two organizations over the prior six months and
  named committers in [OWNERS.md](OWNERS.md).
- Complete an external security review or OpenSSF Best Practices badge review.
- Publish a growth plan for the AAIF Technical Committee, including the project
  definition of Impact graduation.
- Decide whether the profile is ready for a `v1.0` stability commitment.

## Not planned

Agent Trust will not become a certificate authority, an identity provider, an
agent gateway, a transport protocol, a model API, a sandbox, a general policy
engine, a content-safety classifier, or a global discovery service. Those are
components that use or enforce Agent Trust. See the
[proposal](docs/aaif/proposal.md).

## How to help

- Run `uv run agent-trust-conformance run` and report the result.
- Review the specification and open an issue for an unclear rule.
- Build an independent implementation against the fixtures.
- Try a pilot integration and send feedback.
- Add a conformance case for a behavior another implementation must match.
