# 0006 — One monorepo until a product earns a split

**Status:** Accepted
**Date:** 2026-12-11
**Ported from:** `agent-registries/decisions/0014-monorepo-until-split.md`

## Context

The suite has a spec, a core library, runtime products, adapters, a CLI, and a
conformance suite. The contract is not frozen and the builder is small. The
runtime boundary requirement is about processes, keys, and contracts, not about
one Git repository per binary.

## Decision

Start with one repository laid out as a uv workspace of independently
publishable packages:

```text
signet/
  spec/
  packages/signet-core/
  packages/signet-conformance/
  ...
```

Each package has its own `pyproject.toml`, version, dependencies, tests, and
release artifact. The dependency DAG is enforced in CI: `spec -> core ->
product`. No product imports another product. Products compose over the signed
wire contract.

## Consequences

- Atomic contract changes, one CI, one conformance run.
- Runtime boundaries remain explicit and testable.
- A large repository can become a CI bottleneck.
- Accidental coupling is a risk; dependency and contract tests are mandatory.
- Splitting later is a history-preserving move for a package directory.

## When to split

Split when one of these is true: neutral governance, separate release cadence,
separate maintainer, separate security review, language rewrite, connector
explosion, or a commercial boundary.
