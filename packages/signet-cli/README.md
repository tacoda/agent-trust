# signet-cli

The operator surface for the local Signet loop.

```bash
signet init
signet demo
signet registry register-principal --id principal:ian@acme --org acme
signet registry snapshot
signet authority issue-grant --account account:deploy-bot --scope '...'
signet authority issue-credential --account account:deploy-bot --definition ... --instance ... --grant ... --agent-key
signet agent load-credential --file credential.json
signet agent proof --action github.issue.read --resource repo:acme/widgets --input-hash sha256:...
signet attest measure --definition-digest sha256:... --instance instance:run-01 --strength launcher --launcher launcher:open-refinery > attestation.json
signet connect check --object github:acme/widgets > object.json
signet gate check --credential-file credential.json --proof-file proof.json --attestation-file attestation.json --action ... --resource ... --input-hash ...
signet verify receipt --file receipt.json
signet evidence verify
signet evidence export --output bundle.json
```

Every command writes JSON. Global flags (`--state-dir`, `--json`, `--now`,
`--actor`, `--socket`) go before the command. Exit codes: `0` success, `2` usage,
`3` denied, `4` unavailable, `5` verification failed.

## Two-process socket

```bash
# terminal 1
signet init
signet registry serve --socket /tmp/signet.sock

# terminal 2, same state directory
signet --socket /tmp/signet.sock registry snapshot
```

`signet demo` runs the local loop in a temporary directory and prints a JSON
report with the registry, authority, agent, gate, receipt, evidence, attestation,
and object-state checks.
