# Security

Signet is pre-release. Do not deploy it as a security boundary yet.

## Reporting

Report a vulnerability privately to the maintainer rather than in a public
issue. Include the affected version, the fixture or payload, and the expected
and actual verdict.

## Scope

The profile covers identity, authority, enforcement, and evidence. It does not
cover:

- model alignment or prompt injection;
- the security of the host that runs the verifier;
- the honesty of the registry operator;
- the correctness of a policy decision;
- the security of an external certificate authority or KMS.

## Deployment assumptions

- The verifier runs outside the agent's write scope.
- Trust anchors are pinned out of band.
- Keys are not stored in the agent's filesystem or environment.
- Registry, authority, and gate keys are separate.
- The gate has no inbound write path from the agent.
- The evidence log is append-only.
- A missing dependency, receipt sink, or connector is a denial, not a bypass.

## Gate and evidence

The gate signs a receipt for every allow and deny with its own key. The evidence
store verifies that signature on append and exports a bundle without trust
anchors. The auditor pins the gate key out of band.

The gate's nonce cache and last-seen snapshot are in memory in Phase 2. A
restart loses replay and rollback memory unless the deployment persists it. Do
not rely on the reference gate as the only replay or rollback control in a
high-assurance deployment.

The object-state and policy adapters are protocols. Phase 2 ships no real
connector or policy engine. A gate that requires object state without a
connector denies.

## Phase 1 local socket

The local registry adapter uses a Unix socket with mode `0600`. It has no mTLS
and no operator token. It is a development and single-user boundary. Do not
expose it to another user, a container network, or the network. Network
deployment and mTLS are Phase 5 work.

The CLI writes private key files with mode `0600` in the state directory. The
agent sidecar never returns its private key through its public API. The CLI's
`agent rotate` command replaces the key file; the old credential remains valid
until its expiry, but the old key is not retained by the CLI.

If the agent runs as the same OS user as the verifier and key store, nothing is
outside the agent. The profile cannot fix that deployment.
