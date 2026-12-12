# signet-conformance

The executable contract. It loads the normative fixtures from `spec/fixtures`
and runs them against the Python reference implementation.

```bash
uv run signet-conformance run
uv run signet-conformance run --json
uv run signet-conformance list
uv run signet-conformance run --fixtures /path/to/fixtures
```

The runner returns exit code `0` when every case passes, `1` when any case
fails, and `2` for usage errors. A second implementation can reuse the same
fixtures and compare its own results.
