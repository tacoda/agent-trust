# Adoption guide

Agent Trust adoption has four levels. Start at level 1. Do not claim a higher
level than the evidence supports.

| Level | What it means | Evidence |
|---|---|---|
| 1. Conformant | An implementation passes the published conformance suite | Link to implementation, profile version, fixture commit, command output |
| 2. Pilot | A real workflow gates actions with Agent Trust, with a single user or team | Short description of workflow, profile version, known limits |
| 3. Production | A deployed workflow relies on gate decisions and evidence | Organization, use case, deployment scope, version, date, contact, and permission to publish |
| 4. Contributor | The adopter contributes fixtures, specification changes, code, or reviews | Merged pull requests and review activity |

The AAIF Growth stage requires documented production use by at least two
unaffiliated organizations, commits from at least two organizations over the
prior six months, named committers, and a growth plan accepted by a Technical
Committee sponsor. See [`ROADMAP.md`](../ROADMAP.md).

## 1. Run the conformance suite

Any implementation, in any language, can test against the fixtures:

```bash
uv sync
uv run agent-trust-conformance run
uv run agent-trust-conformance run --json > conformance-report.json
```

The runner executes the cases in [`spec/fixtures/`](../spec/fixtures/). An
implementation does not need to import the Python package. The contract is the
bytes and the expected verdicts in [`spec/06-conformance.md`](../spec/06-conformance.md).

To record a conformant implementation:

1. Open an issue using the **Implementation / conformance report** template.
2. Include the implementation name and language, repository URL, profile
   version, fixture commit, the command used, and the pass/fail count.
3. Add the result to [`ADOPTERS.md`](../ADOPTERS.md) after confirmation.

The reference implementation in this repository is listed separately in
ADOPTERS.md. It is not counted as independent adoption.

## 2. Run a pilot

A safe pilot uses the deployment assumptions in
[`SECURITY.md`](../SECURITY.md):

- run the gate outside the agent's write scope;
- pin trust anchors out of band;
- keep authority, registry, gate, agent, publisher, attestation, and connector
  keys separate;
- use persistent gate state for nonces and last-seen snapshots;
- require a signed grant, attestation evidence, issuer binding, registry
  binding, and publisher signature;
- sign and anchor evidence checkpoints outside the gate's database;
- use a policy enforcement point that computes the action, resource, and input
  hash from the real request.

Start with one action type and one target system. Record the workflow, the
profile version, the deployment limits, and the feedback you send back.

The proposal lists integration entry points for MCP, A2A, Agent Skills,
AGENTS.md, Open Responses, OpenEnv, OpenSandbox, Agent Router, agentgateway,
and Goose in
[`docs/aaif/proposal.md`](aaif/proposal.md#7-interoperability-profiles).

## 3. Move to production

A production deployment needs the full secure deployment checklist in
[`SECURITY.md`](../SECURITY.md). In particular:

- keys live in an HSM, KMS, keychain, or separate process;
- network hops use TLS with peer authentication;
- the evidence log is append-only and has an external anchor;
- trust-anchor rotation and revocation have a runbook;
- backup and restore are tested for registry, gate state, and evidence;
- a missing dependency or connector is a denial, not a bypass.

Record production use in [`ADOPTERS.md`](../ADOPTERS.md) with the organization's
permission. Do not publish a logo or name without written consent.

## 4. Contribute

- Report an unclear rule or a gap with the specification change template.
- Add a conformance case for behavior another implementation must match.
- Contribute documentation, adapters, or code under the rules in
  [`CONTRIBUTING.md`](../CONTRIBUTING.md).
- Nominate contributors for committer status through
  [`GOVERNANCE.md`](../GOVERNANCE.md).

## Reporting evidence honestly

- List only results you ran against a named fixture commit.
- State the profile version and implementation version.
- Do not call the Python reference implementation an independent adopter.
- Do not describe a pilot as production use.
- Keep security reports private under [`SECURITY.md`](../SECURITY.md).

If an implementation passes some cases and fails others, report the failures
too. Failing cases are useful specification feedback.
