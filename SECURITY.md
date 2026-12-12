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
- Registry and authority write APIs use mTLS or an operator token with a
  separate role.
- The gate has no inbound write path from the agent.
- The evidence log is append-only.
- A missing dependency is a denial, not a bypass.

If the agent runs as the same OS user as the verifier and key store, nothing is
outside the agent. The profile cannot fix that deployment.
