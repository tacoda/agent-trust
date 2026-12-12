# Contributing

## Setup

```bash
uv sync
uv run pytest
uv run signet demo
uv run signet-conformance run
uv run signet gate check --help
uv run signet evidence verify
```

## Dependency graph

```text
spec -> core -> product
```

- `signet-core` depends on nothing in the workspace.
- `signet-registry`, `signet-authority`, `signet-agent`, `signet-gate`,
  `signet-evidence`, `signet-attest`, and `signet-connect` depend only on
  `signet-core`.
- `signet-cli` composes the registry, authority, agent, gate, evidence, attest,
  and connect products.
- Products do not import each other. The authority uses the `RegistryClient`
  protocol, not the registry implementation.
- `signet-conformance` depends only on core.

`tests/contract` enforces the graph and the no-clock rule for products.

## Rules

1. The spec is normative. If code and spec disagree, decide which is wrong and
   change both in the same change.
2. Core is pure. It must not import a network client, a database, subprocess,
   the clock, or the environment.
3. Products take `now` from the caller. Only the CLI and the Unix-socket server
   read a clock at the edge.
4. Products do not import each other. They compose over the signed wire
   contract. The gate reaches evidence, policy, and object state through
   protocols, not imports.
5. Add a conformance case for every behavior that another implementation must
   match. A test that only the reference implementation can run is not a
   conformance case.
6. Keep `ext` for additive fields. Do not silently add a field to a signed
   payload type.
7. Do not hand-edit generated fixtures. Run the generator.

## Changing a fixture

```bash
uv run python scripts/gen_fixtures.py
uv run signet-conformance run
```

The generator writes the fixed keys and signed envelopes to `spec/fixtures` and
mirrors them into the conformance package for installed use. Review the diff; a
changed signature means the payload or the key changed. A deterministic
signature is not a cosmetic diff.

## Adding a denial code

A denial code is part of the public contract. Add it to
`packages/signet-core/src/signet/deny.py`, document it in
`spec/05-verification.md`, and add a fixture case that produces it.

## Adding a product

1. Create `packages/signet-<name>/` with its own `pyproject.toml`, README,
   license, `py.typed`, and tests.
2. Depend on `signet-core` only, unless the product is a composition surface
   such as the CLI.
3. Add it to the root workspace dependencies and `tool.uv.sources`.
4. Add a contract test for the dependency graph and version.
5. Add a conformance or integration case that proves the product's contract.

## License

Contributions are Apache-2.0. Documentation and schemas are intended to be
CC-BY-4.0 when the profile moves to a neutral home.
