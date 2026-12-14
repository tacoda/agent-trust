# AAIF project proposal submission draft

**Status:** draft, not submitted. Do not represent Agent Trust as an AAIF
project. Admission requires the full approval gate in the
[AAIF Project Proposal Process](https://github.com/aaif/technical-committee/blob/main/project_proposal_process.md).

Use this document to prepare the GitHub issue in the
[AAIF project proposals repository](https://github.com/aaif/project-proposals).
The issue template is the authoritative form. Copy the answers below into the
form after completing the pre-submission checklist.

## Pre-submission checklist

- [ ] Confirm the project contact and legal signatory details, including country.
- [x] Confirm the project website URL: <https://www.tacoda.dev/agent-trust/> is
      live on GitHub Pages from `site/` via GitHub Actions.
- [ ] Confirm whether a dedicated custom domain is wanted later. The current
      URL follows the account's existing `tacoda.dev` Pages configuration.
- [ ] Confirm the final license statement for code and for the specification/docs.
- [ ] Review the current AAIF Project Lifecycle Policy and Project Proposal
      Process before posting; update references if they changed.
- [ ] Add any real early interest or adoption evidence, with permission, to
      `ADOPTERS.md` and this draft.
- [ ] Remove every placeholder in square brackets.
- [ ] Decide whether to request a Technical Committee sponsor.
- [ ] Confirm that no public announcement is made before all five approval-gate
      conditions are met.

## Form answers

### Project Name

Agent Trust

### Project Description

Agent Trust is a proposed open standard for verifiable authority, delegation,
and dynamic trust at an autonomous agent's action boundary. It defines a
canonical signed envelope with ML-DSA-65/ML-DSA-87 signatures; five layers
(principal, account, definition, instance, and grant); immutable credentials and
grants from an authority; mutable, versioned, signed snapshots from a registry;
proof of possession; attestation evidence and hardware quotes; object-state
statements; a fail-closed gate with an ordered verification sequence; signed
allow and deny receipts with an append-only evidence chain; and a conformance
suite with fixed bytes and expected verdicts.

The project started in December 2026 as a working prototype for delegated
authority. The repository contains the `agent-trust/v0.1` profile, JSON
schemas, 141 conformance fixtures, a Python reference implementation, a
security audit, and an AAIF proposal. The standard is the product; the
implementation is a test aid. Agent Trust consumes identity credentials from an
identity provider and does not replace the identity provider.

Repository: <https://github.com/tacoda/agent-trust>

### Preferred Lifecycle Stage

**Sandbox.**

Rationale: the profile is a working public draft with a reference
implementation and conformance suite, but the project has one maintainer and no
external production adoption yet. The Sandbox thesis is in
[`docs/aaif/sandbox-thesis.md`](sandbox-thesis.md).

### Alignment with AAIF Mission

AAIF's Identity & Trust working group defines its scope as portable identity and
dynamic trust for autonomous agents: delegation protocols, cross-domain
identity, and how permissions flow across agent-to-agent interactions. Agent
Trust addresses the authority, delegation, dynamic-trust, and evidence portions
of that scope with a neutral, testable contract.

It improves interoperability by giving MCP, A2A, Agent Skills, AGENTS.md,
gateways, sandboxes, and runtimes one shared object model for who is acting,
what is allowed now, who authorized it, and why a verifier should believe it.
It does not replace an identity provider, transport protocol, policy engine,
gateway, or sandbox.

### Relation to Existing AAIF Projects

Agent Trust is a layer that AAIF projects can carry or enforce:

| AAIF project | Relationship |
|---|---|
| Model Context Protocol (MCP) | Binds a tool call to an agent credential, proof, grant, and receipt. MCP carries the call; Agent Trust answers who is calling and whether the call is authorized now. |
| Agent2Agent (A2A) | Carries a signed grant and credential chain between agents; the receiving gate verifies the chain instead of trusting an asserted caller identity. |
| Agent Skills | A skill declares required actions and resources; the grant and gate enforce them, and the definition digest binds the running skill bundle. |
| AGENTS.md | Project instructions describe behavior; Agent Trust binds the definition that carries those instructions to a signed digest. |
| Open Responses | Binds the model definition and runtime instance; it does not validate response content. |
| OpenEnv | Environment actions can use the same credential, proof, grant, and receipt chain. |
| OpenSandbox | Sandbox supplies isolation; Agent Trust supplies authority and trust context at the enforcement point. |
| Agent Router | Routes on verified claims instead of self-asserted labels. |
| agentgateway | Gateway calls the gate contract, emits receipts, and enforces object state at the network edge. |
| Goose | Runtime uses key custody and proofs, and places the gate at tool boundaries. |

Agent Trust is not a certificate authority, identity provider, gateway,
transport protocol, model API, sandbox, policy engine, or discovery service.
The full mapping is in [`docs/aaif/proposal.md`](proposal.md).

### Example Use Cases and Evidence of Adoption

**Current evidence:** no external adopters or independent conformant
implementations are recorded yet. As of 2026-12-14, the repository has one
maintainer. The project does not claim adoption it cannot show.

**Use cases:**

1. An enterprise gate decides whether an agent may call a tool now by checking
   a credential, proof, signed grant, registry snapshot, attestation, and object
   state, then emits a signed receipt.
2. Agent A delegates a narrower subset of its authority to Agent B across an
   organization boundary. Agent B verifies the chain and attenuation at its own
   gate.
3. A gateway routes a request on verified claims (principal, account,
   definition, assurance) instead of self-asserted labels.
4. An auditor verifies the append-only receipt chain and a signed checkpoint
   without re-running the agent.

**Early interest plan:** present the proposal to the Identity & Trust working
group, invite review from MCP, A2A, gateway, and runtime maintainers, and record
every confirmed conformance result or pilot in
[`ADOPTERS.md`](../../ADOPTERS.md). The Sandbox case for the project before
adoption is in [`sandbox-thesis.md`](sandbox-thesis.md).

### Technical Committee Sponsor (if identified)

None identified yet.

### GitHub Repository URL

<https://github.com/tacoda/agent-trust>

### License

Apache-2.0 for code, schemas, and documentation in the repository. The proposal
states an intent to license documentation and schemas under CC-BY-4.0 when the
profile moves to a neutral home; that split is to be confirmed with AAIF and
Linux Foundation staff.

### Governance Model

The project uses the public governance in [`GOVERNANCE.md`](../../GOVERNANCE.md),
maintainer list in [`OWNERS.md`](../../OWNERS.md), contribution rules in
[`CONTRIBUTING.md`](../../CONTRIBUTING.md), and specification change process in
[`spec/CONTRIBUTING.md`](../../spec/CONTRIBUTING.md). It uses lazy consensus and
recorded decisions now, with an explicit single-maintainer exception while the
project is in Sandbox. On admission it intends to adopt the AAIF technical
charter.

### CI/CD & Release Workflow

GitHub Actions runs on every push to `main` and every pull request:

- Python 3.11 and 3.12 on Ubuntu;
- `ruff format --check` and `ruff check`;
- the full pytest suite, including property and contract tests;
- the conformance runner (`agent-trust-conformance run`);
- end-to-end local loop demos with ML-DSA-65 and ML-DSA-87;
- `uv build` for source and wheel.

Releases use semantic version tags and the process in
[`RELEASING.md`](../../RELEASING.md). The tag workflow
[`.github/workflows/release.yml`](../../.github/workflows/release.yml) rebuilds,
tests, publishes to PyPI with trusted publishing, and creates a GitHub release.
No public package release has been published yet; `0.1.0` is the current draft.
Profile versions (`agent-trust/v0.1`) are separate from package versions.

### Public-Facing Contribution Process for Specifications

Specification changes use [`spec/CONTRIBUTING.md`](../../spec/CONTRIBUTING.md)
and the public GitHub issue template for specification changes. Editorial fixes
use a pull request. Additive changes need a public issue, specification and
schema updates, a conformance fixture, and compatibility notes. Breaking
changes need a new profile version or payload type and a decision record in
[`decisions/`](../../decisions/). Contributions require DCO sign-off and follow
the [Code of Conduct](../../CODE_OF_CONDUCT.md).

### Publicly Accessible Issue Tracker

<https://github.com/tacoda/agent-trust/issues>

### External Project Dependencies

The runtime, development, and build dependencies with licenses are listed in
[`docs/dependencies.md`](../../docs/dependencies.md). Runtime dependencies are
`cryptography` (Apache-2.0 OR BSD-3-Clause) and `pydantic` (MIT). All are
permissively licensed. The standard itself has no required implementation
dependency.

### Maintainers & Contributors

Current maintainer and committer:

- Ian Johnson, [@tacoda](https://github.com/tacoda), Tacoda, lead maintainer,
  tacoda@hey.com.

Contribution history:
<https://github.com/tacoda/agent-trust/graphs/contributors>

As of 2026-12-14 there are no external committers. The project is seeking
contributors and committers from other organizations. See
[`OWNERS.md`](../../OWNERS.md) and
[`GOVERNANCE.md`](../../GOVERNANCE.md#becoming-a-maintainer-or-committer).

### Leadership Team & Decision Process

Leadership is listed in [`OWNERS.md`](../../OWNERS.md). Decisions use the
process in [`GOVERNANCE.md`](../../GOVERNANCE.md): public issues and pull
requests, lazy consensus, recorded decisions, simple-majority maintainer vote
with a quorum of two, and a documented single-maintainer exception until more
committers join.

### Lifecycle Stage Evidence

- Sandbox thesis: [`docs/aaif/sandbox-thesis.md`](sandbox-thesis.md)
- Roadmap and growth milestones: [`ROADMAP.md`](../../ROADMAP.md)
- Full proposal: [`docs/aaif/proposal.md`](proposal.md)
- Adoption tracking: [`ADOPTERS.md`](../../ADOPTERS.md) and
  [`docs/adoption.md`](../../docs/adoption.md)

### Security

- Security policy: [`SECURITY.md`](../../SECURITY.md)
- Design and implementation audit: [`docs/security-audit.md`](../security-audit.md)
- Residual risks and deployment requirements are documented in the audit and in
  README.
- No OpenSSF Best Practices badge yet. The project intends to apply after
  external review.
- Private vulnerability reporting is available through the repository Security
  tab.

### Website URL

<https://www.tacoda.dev/agent-trust/> — GitHub Pages from `site/` via GitHub
Actions. Replace with a dedicated custom domain if one is created later.

### Documented Governance Practices (if any)

[`GOVERNANCE.md`](../../GOVERNANCE.md), [`OWNERS.md`](../../OWNERS.md),
[`CONTRIBUTING.md`](../../CONTRIBUTING.md),
[`spec/CONTRIBUTING.md`](../../spec/CONTRIBUTING.md), and
[`CODE_OF_CONDUCT.md`](../../CODE_OF_CONDUCT.md).

### Links to Social Media Accounts

None.

### Trademark and accounts

The submitter must check the acknowledgement in the issue form and confirm that
on admission the project will transfer its trademarks and required accounts to
the Linux Foundation under the contribution agreement. Do not check or submit
until the legal signatory has confirmed this.

### Details of Existing Financial Sponsorship

None.

### Infrastructure Needs or Requests

None at present beyond standard GitHub-hosted CI. If the project reaches Growth
with multiple implementations, a shared conformance report dashboard or
interoperability test matrix would help.

### Additional Information

This is a pre-submission draft maintained in the project repository. No
announcement or claim of AAIF affiliation will be made before all conditions in
the AAIF approval gate are met.

## Contact information

### Application contact

Ian Johnson, tacoda@hey.com

### Contributing or sponsoring entity signatory

To be confirmed before submission:

| Name | Country | Email address |
|---|---|---|
| Ian Johnson | [confirm country] | tacoda@hey.com |
