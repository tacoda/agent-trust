# signet-connect

Answers current target-state questions with short-lived signed statements.

```python
from signet_connect import ConnectService, GitHubConnector

service = ConnectService(
    connect_key,
    connectors={"github": GitHubConnector(token=github_token)},
)
statement = service.check("github:acme/widgets", now=1_786_000_000)
```

Connectors hold target credentials; the gate does not. A connector failure is
an error, not a clean state. `unknown` is a state, not a clean state.
