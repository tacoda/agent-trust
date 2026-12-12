# signet-attest

Produces signed launch evidence for `self`, `launcher`, `platform`, and
`hardware` strengths. It measures a definition manifest and an environment; it
does not decide which strength is acceptable.

```python
from signet_attest import AttestationAdapter, DefinitionManifest

manifest = DefinitionManifest(
    model="gpt-5",
    prompt="You are a release bot.",
    tools=("github.issue.read",),
    config={"temperature": 0},
    harness="open-refinery",
)
adapter = AttestationAdapter(attest_key, strength="launcher", launcher="launcher:open-refinery")
evidence = adapter.measure(manifest, "instance:run-01", now=1_786_000_000)
```

The issuer decides the minimum strength. Attest refuses to quietly raise a
strength when a measurement is missing.
