# 0005 — Python 3.11+ reference implementation

**Status:** Accepted
**Date:** 2026-12-11
**Ported from:** `agent-registries/decisions/0002-python-reference.md`

## Context

The contract is language-neutral. The first consumer, Open Refinery, is a Python
3.11+ service. A second likely consumer, Keystone, is Go. A reference
implementation must be chosen before code starts because it shapes the API and
the conformance runner.

## Decision

- Write the normative profile and fixtures first.
- Write the reference implementation in Python 3.11+ as the import package
  `agent-trust`, in one distribution `agent-trust`.
- Keep every module free of FastAPI, SQLModel, and Open Refinery imports.
- Provide a thin Go client after the Python implementation is stable.

## Consequences

- Fastest path to the first real deployment.
- The fixtures keep the Python implementation honest and let a second language
  follow without re-deriving semantics.
- Python distribution is heavier than a Go single binary.
- A second language is still needed for the Keystone path.

## Constants

- Python `>=3.11`.
- Runtime dependencies: `cryptography` and `pydantic`.
- SQLite first; Postgres is an adapter, not a rewrite.
