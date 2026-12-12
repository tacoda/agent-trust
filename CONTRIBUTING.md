# Contributing

## Setup

```bash
uv sync
uv run pytest
uv run signet-conformance run
```

## Rules

1. The spec is normative. If code and spec disagree, decide which is wrong and
   change both in the same change.
2. Core is pure. It must not import a network client, a database, subprocess,
   the clock, or the environment.
3. Products do not import each other. They compose over the signed wire
   contract. The dependency check in `tests/contract` enforces this.
4. Add a conformance case for every behavior that another implementation must
   match. A test that only the reference implementation can run is not a
   conformance case.
5. Keep `ext` for additive fields. Do not silently add a field to a signed
   payload type.
6. Do not hand-edit generated fixtures. Run the generator.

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

## License

Contributions are Apache-2.0. Documentation and schemas are intended to be
CC-BY-4.0 when the profile moves to a neutral home.
