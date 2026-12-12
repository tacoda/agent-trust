# signet-registry

The mutable directory for Signet. It stores principals, accounts, definitions,
instances, grants, and events in SQLite, and serves signed snapshots with a
monotonic version and a Merkle root.

```python
from signet import crypto
from signet_registry import Registry, Store

registry = Registry(
    Store("registry.db"),
    crypto.generate_keypair(),
    registry_id="registry:acme",
)
envelope = registry.snapshot(now=1_786_000_000)
```

## Rules

- Every write is one transaction: entity update, event append, optional
  idempotency record.
- The version equals the last event sequence.
- Snapshots are signed by the registry key. The registry never signs a
  credential.
- Agent accounts (`account:`, `agent:`, `instance:`, `run:`) are rejected as
  writers.
- A write accepts an idempotency key and, for updates, an `expected_version`.

## Unix socket adapter

```python
from signet_registry import RegistryClient, serve

with serve(registry, "/tmp/signet.sock", clock=lambda: 1_786_000_000):
    client = RegistryClient("/tmp/signet.sock")
    envelope = client.snapshot(now=1_786_000_000)
```

The socket is mode `0600`. The adapter uses HTTP/JSON and reads the clock at the
edge; library methods still receive an explicit `now`.
