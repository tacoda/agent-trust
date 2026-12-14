# Governance

**Status:** interim project governance for the public draft of Agent Trust
(`agent-trust/v0.1`).

**Scope:** the specification, JSON schemas, conformance fixtures, conformance
runner, and Python reference implementation in this repository.

**Current lead maintainer:** Ian Johnson ([@tacoda](https://github.com/tacoda)).
The current maintainer list is in [OWNERS.md](OWNERS.md).

Agent Trust is proposed as a neutral open standard and is not yet an AAIF
project. Until AAIF admission and technical onboarding are complete, this
document describes how the project is run in public. After admission, the Linux
Foundation technical charter and the
[AAIF Project Lifecycle Policy](https://github.com/aaif/technical-committee/blob/main/governance/project-lifecycle-policy.md)
govern the project.

## Principles

1. **The specification is normative.** If the reference implementation and the
   specification disagree, decide which is wrong and change both in the same
   pull request.
2. **Conformance is the contract.** A behavior that independent implementations
   must match has a conformance case in [`spec/fixtures/`](spec/fixtures/).
3. **Decisions are public.** Design decisions are recorded in
   [`decisions/`](decisions/). Security reports are handled privately under
   [SECURITY.md](SECURITY.md).
4. **Neutrality is a requirement.** Agent Trust must not depend on one vendor,
   one identity provider, one registry, or one runtime.
5. **Security-critical changes get extra review.** Changes to signed objects,
   keys, trust anchors, verification order, denial codes, or persistent gate
   state need the security note described in [CONTRIBUTING.md](CONTRIBUTING.md).

## Roles

- **Users and implementers** adopt the profile, run the conformance suite, and
  report gaps through GitHub issues.
- **Contributors** submit issues, specification text, schemas, fixtures, tests,
  documentation, and code. Every contributor must follow the
  [Code of Conduct](CODE_OF_CONDUCT.md) and sign off commits under the
  Developer Certificate of Origin (DCO).
- **Committers** have write access and can review and merge pull requests. The
  current committers are listed in [OWNERS.md](OWNERS.md).
- **Maintainers** are committers who also set release scope, approve releases,
  and decide project process. All maintainers are committers.
- **Lead maintainer** coordinates releases, security reports, and AAIF
  submission work, and breaks deadlocks when consensus cannot be reached.
- **AAIF Technical Committee and Governing Board** take over stage reviews,
  votes, and charter oversight after admission.

## Decision process

### Routine changes

Routine changes use a pull request and lazy consensus:

1. Open a pull request that explains the problem, the change, and the tests.
2. Allow at least 7 calendar days for review.
3. A maintainer merges when the pull request has approval and no unresolved
   objection.

Small typo and link fixes can be merged immediately by a maintainer.

### Objections and deadlocks

An objection must state the technical or security reason. The maintainers try to
resolve it in the pull request. If they cannot reach consensus, maintainers vote;
a simple majority decides, with a quorum of two maintainers. While the project
has only one maintainer, the lead maintainer decides after the public comment
period and records the rationale in the issue or decision record. Security-critical
changes should also get an external reviewer when one is available.

This single-maintainer exception is a known Sandbox-stage limitation. The
project intends to add committers from other organizations before applying for
AAIF Growth.

### Specification changes

Specification changes follow [spec/CONTRIBUTING.md](spec/CONTRIBUTING.md):

- editorial fixes go through a normal pull request;
- additive changes need a public issue, a conformance case, and compatibility
  notes;
- breaking changes need a new profile version or payload type and a decision
  record in [`decisions/`](decisions/).

Approved decisions are not rewritten. A new numbered decision supersedes an
older one and links both ways.

### Security issues

Security reports follow [SECURITY.md](SECURITY.md). The maintainer coordinates a
private fix, a conformance case, and a disclosure note. A public pull request
must not include exploit details before disclosure.

## Becoming a maintainer or committer

1. Make sustained, useful contributions over time, such as specification text,
   fixtures, tests, code, or careful reviews.
2. Show that you can follow the security rules and review other contributions
   constructively.
3. A maintainer nominates the contributor in a public issue.
4. Existing maintainers accept the nomination by lazy consensus over 7 days.
5. Add the new committer to [OWNERS.md](OWNERS.md).

Committers who are inactive for 12 months move to the emeritus list in
OWNERS.md. An emeritus committer can return on request without a new review
period. A committer may be removed immediately for a Code of Conduct violation,
a security breach, or repeated refusal to follow the project rules.

## Changing this governance

Open a pull request that changes this file and allow 14 calendar days for public
comment. Maintainers approve the change under the decision process above. After
AAIF admission, changes also follow the technical charter and Linux Foundation
process.

## Licensing, assets, and trademarks

- Code is licensed under Apache-2.0. See [LICENSE](LICENSE).
- Documentation and schemas are intended to be licensed under CC-BY-4.0 when the
  profile moves to a neutral home. The final split is to be confirmed with AAIF
  and Linux Foundation staff.
- Contributions are accepted under the DCO sign-off in CONTRIBUTING.md.
- If accepted into AAIF, the project will transfer its name, trademarks,
  domains, and required accounts to the Linux Foundation under the contribution
  agreement.
- The project does not collect telemetry.

## Communication

- GitHub issues and pull requests are the official project channels.
- Roadmap and status are in [ROADMAP.md](ROADMAP.md).
- Adoption and conformance reports are tracked in [ADOPTERS.md](ADOPTERS.md) and
  [docs/adoption.md](docs/adoption.md).
- Security reports use the private channel in [SECURITY.md](SECURITY.md).
- No chat channel exists yet. If one is created, it will be listed here and in
  the README.

## Conflict of interest

Maintainers disclose any employment, funding, or commercial interest that could
affect a decision. A maintainer with a direct conflict does not decide the
issue alone. This rule applies to vendors that build products on Agent Trust.
