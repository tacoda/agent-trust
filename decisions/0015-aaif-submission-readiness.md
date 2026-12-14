# 0015 — AAIF submission readiness and open governance

**Status:** Accepted
**Date:** 2026-12-14

## Context

Decision 0012 proposes Agent Trust to the AAIF Identity & Trust working group.
The AAIF project proposal process asks for more than the proposal document:
governance, maintainers and decision process, a public specification change
process, a release workflow, a 6 to 12 month roadmap, adoption evidence, a
website, and a statement of the preferred lifecycle stage. The project has one
maintainer and no external adopters yet.

## Decision

- Target the **Sandbox** stage for the first AAIF submission.
- Publish interim open governance in `GOVERNANCE.md` and the maintainer list in
  `OWNERS.md`. Use lazy consensus and recorded decisions, with an explicit
  single-maintainer exception until more committers join.
- Publish a 6 to 12 month roadmap in `ROADMAP.md` with Growth graduation
  criteria.
- Publish a one-to-two page Sandbox thesis in `docs/aaif/sandbox-thesis.md` and
  a pre-filled submission draft in `docs/aaif/submission.md`.
- Track implementations, pilots, and production adopters in `ADOPTERS.md` and
  document the evidence rules in `docs/adoption.md`. Do not invent adoption
  evidence.
- Document the specification contribution process in `spec/CONTRIBUTING.md`,
  require DCO sign-off, and add issue and pull request templates.
- Document the release process and add a tag-triggered release workflow.
- Add a static project website under `site/` with a GitHub Pages workflow as
  the website URL for the submission.
- Do not claim AAIF affiliation or make an announcement until the AAIF approval
  gate is complete.

## Consequences

- The project has the public governance, architecture-of-participation, and
  roadmap artifacts the AAIF intake review asks for.
- The single-maintainer limitation and lack of adoption are stated honestly in
  the Sandbox thesis and every submission draft.
- Website, PyPI trusted publishing, contact details, and legal signatory
  details remain operator tasks before posting the proposal issue.
- After AAIF admission, the technical charter and Linux Foundation onboarding
  replace or amend the interim governance.

## Alternatives

- **Wait for adoption before writing governance.** Rejected: Sandbox exists for
  projects that need neutral governance before adoption patterns settle, and
  the AAIF submission form asks for governance now.
- **Apply for Growth.** Rejected: Growth requires two unaffiliated production
  adopters, multi-organization committers, and a growth plan. The project does
  not meet those criteria yet.
- **Claim early interest from working-group membership.** Rejected: membership
  in the working group is not adoption evidence. Record only confirmed results.
