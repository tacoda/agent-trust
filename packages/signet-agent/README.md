# signet-agent

A per-agent sidecar that holds the instance private key and produces proofs of
possession. The private key is never returned by the public API.

```python
from signet_agent import AgentSidecar

sidecar = AgentSidecar()
sidecar.load_credential(credential_envelope, issuer_store, now=1_786_000_001)
proof = sidecar.proof(
    "github.issue.read",
    "repo:acme/widgets",
    "sha256:...",
    now=1_786_000_002,
)
```

## Rules

- The credential key must match the sidecar key.
- The proof binds the credential hash, action, resource, input hash, nonce, and
  time window.
- A local allowlist and a maximum proof TTL are enforced.
- A proof cannot outlive the cached credential.
- Rotation generates a new key, clears the current credential, and retires the
  old key until its credential expires.
- No public method returns the private key.

The sidecar does not decide policy or mint credentials.
