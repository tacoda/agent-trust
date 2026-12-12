# signet-authority

Issues short-lived credentials and grants after checking a fresh signed registry
snapshot.

```python
from signet_authority import Authority, AuthorityConfig, LocalEd25519Signer

authority = Authority(
    LocalEd25519Signer(authority_key),
    registry,
    registry.trust_store,
    config=AuthorityConfig(issuer_id="authority:acme"),
    registry_id="registry:acme",
)
grant = authority.issue_grant(
    "account:deploy-bot",
    scope,
    now=1_786_000_000,
    budget={"tokens": 1000},
    delegation_depth=2,
    delegable_to=["account:child-bot"],
)
credential = authority.issue_credential(
    account_id="account:deploy-bot",
    definition_id="definition:deploy-bot@1",
    instance_id="instance:run-01",
    grant_id=grant["payload"]["id"],
    key=instance_public_key,
    now=1_786_000_000,
)
```

The authority is not a CA. It uses a signer plugin, holds no mutable directory,
and never reads target-system state. It verifies the registry snapshot with a
pinned registry key and rejects rollback and equivocation.

`registry` may be the local `Registry` or the `RegistryClient` over a Unix
socket. The authority only needs the `snapshot` and `register` methods.
