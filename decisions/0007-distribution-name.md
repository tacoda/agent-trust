# 0007 — Repository `signet`, distribution `signetlib`

**Status:** Proposed
**Date:** 2026-12-11
**Ported from:** `agent-registries/decisions/0007-distribution-name.md`

## Context

`signet` on PyPI is already used by an unrelated package. The repository and
remote are `tacoda/signet`. The name fits the three modules: a signet is a seal
that authenticates a document and a ring worn by the principal.

## Decision

- Repository and project name: **Signet**.
- Python import package: `signet`.
- PyPI distribution name: `signetlib` until a better free name is chosen.
- CLI command: `signet` (planned); `signet-conformance` (present).
- If the project is published under another name later, the import package and
  the profile stay `signet`.

## Consequences

- No rename of the repository or the docs.
- `pip install signetlib` then `import signet` is unambiguous.
- A distribution name that differs from the import name is a small surprise.
- The PyPI name is not final.
