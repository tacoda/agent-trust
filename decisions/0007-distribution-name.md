# 0007 — Repository and distribution names

**Status:** Accepted
**Date:** 2026-12-11
**Updated:** 2026-12-12 after the repository rename.

## Context

The working name was AgentId, with distribution `agentidlib`. `agentid` is
already taken on PyPI by a service that covers the identity piece. A standard
focused on authority, delegation, and dynamic trust needs a name that does not
compete with the identity provider.

`agent-trust` is free on PyPI and matches the AAIF “Identity & Trust” framing:
the identity provider answers who; Agent Trust answers whether to trust the
authority now.

## Decision

- Repository and project name: **Agent Trust**.
- Profile version: `agent-trust/v0.1`.
- Python import package: `agent_trust`.
- PyPI distribution name: `agent-trust`.
- CLI commands: `agent-trust` and `agent-trust-conformance`.
- If the project is published under another name later, the import package and
  the profile stay `agent-trust` / `agent_trust`.

## Consequences

- `pip install agent-trust` then `import agent_trust` is unambiguous.
- The wire namespace uses the hyphenated name: `agent-trust/v0.1`,
  `agent-trust.credential.v1`, and `urn:agent-trust:schema`.
- The Python namespace uses the underscore name: `agent_trust`.
- Identity providers remain the source of identity. Agent Trust consumes their
  credentials and does not replace them.
