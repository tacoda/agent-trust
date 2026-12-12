# 0007 — Repository and distribution names

**Status:** Accepted
**Date:** 2026-12-11
**Updated:** 2026-12-12 after the repository rename.

## Context

`agentid` on PyPI is already used by an unrelated package. The repository and
remote are `tacoda/agentid`. The name fits the standard: an agent identity that
authenticates a definition and a delegation.

## Decision

- Repository and project name: **AgentId**.
- Profile version: `agentid/v0.1`.
- Python import package: `agentid`.
- PyPI distribution name: `agentidlib`.
- CLI commands: `agentid` and `agentid-conformance`.
- If the project is published under another name later, the import package and
  the profile stay `agentid`.

## Consequences

- `pip install agentidlib` then `import agentid` is unambiguous.
- A distribution name that differs from the import name is a small surprise.
- The PyPI name is not final.
