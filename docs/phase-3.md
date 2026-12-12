# Phase 3 — Attest and connect

Status: complete for the local loop.

Phase 3 adds launch measurement and signed object-state statements. The
authority and gate can require attestation evidence, check the measured
definition digest, and deny an action when the target object is suspended,
unknown, stale, or unreachable.

## Deliverables

### `signet-attest`

- `DefinitionManifest` covering model, prompt, tools, configuration, charter,
  and harness. The digest, not the manifest, travels in the evidence.
- `AttestationAdapter` for `self`, `launcher`, `platform`, and `hardware`
  strengths.
- Signed `signet.attestation.v1` evidence binding definition digest,
  environment digest, instance, launcher, measurement time, and strength.
- `verify_evidence` with a minimum-strength check.
- An adapter cannot measure above or below its own strength.
- A launcher strength requires a launcher id.

### `signet-connect`

- `ConnectService` with one connector per object scheme.
- `HttpConnector`: generic HTTP/JSON state checks with token, state field,
  attribute selection, and timeout.
- `GitHubConnector`: repository state from the GitHub REST API; archived or
  disabled repositories map to `suspended`, 404 to `unknown`.
- `StaticConnector` for tests and demos.
- Short-lived signed `signet.object_state.v1` statements.
- Connector failures raise `ConnectorUnavailable`; they never become a clean
  state.

### Authority and gate

- The authority accepts optional attestation evidence, verifies it against a
  pinned attestation key, and checks definition digest, instance, strength, and
  minimum strength.
- The gate accepts attestation evidence in the authorize request, verifies it,
  and checks the same bindings. A gate can require evidence.
- The gate verifies object-state statements with a pinned connect key and denies
  suspended, revoked, unknown, stale, or unreachable state.
- The CLI adds `attest measure`, `connect check`, `--attestation-file` on
  credential issuance and gate checks, and object-state wiring on `gate check`.

## Acceptance evidence

| Criterion | Evidence |
|---|---|
| Self launch denied when the gate requires launcher | `tests/gate/test_gate.py::test_self_evidence_below_launcher_minimum`, `signet demo` |
| Measured definition digest mismatch denied | `tests/authority/test_authority.py::test_attestation_evidence_digest_mismatch`, `tests/gate/test_gate.py::test_attestation_evidence_digest_mismatch`, `signet demo` |
| Suspended target denied with a valid credential | `tests/gate/test_gate.py::test_object_state_suspended`, `test_object_state_active_allows` (control), `tests/connect/test_connect.py`, `signet demo` |
| Stale object-state statement denied | `tests/gate/test_gate.py::test_object_state_stale_denied`, `signet demo` |
| Connector outage denies | `tests/gate/test_gate.py::test_object_state_connector_outage_denied`, `signet demo` |
| Attestation evidence required | `tests/authority/test_authority.py::test_attestation_evidence_required`, `tests/gate/test_gate.py::test_attestation_evidence_required` |
| Real object-state connectors | `tests/connect/test_connect.py` with local HTTP and GitHub-shaped fixtures |
| CLI attest and connect commands | `tests/cli/test_gate_cli.py` |

`signet demo` now prints twenty-five checks, all `true`, including attestation
evidence verification, self-vs-launcher denial, definition-digest mismatch,
object-state allow, suspended denial, stale denial, connector outage denial, and
the evidence chain.

## Design notes

- The manifest digest is the definition digest. The authority and gate compare
  the evidence digest with the current definition record.
- Attestation evidence is signed by an adapter key. The authority and gate pin
  the keys they accept; the adapter does not set the minimum strength.
- The connect service holds one connect key. Connectors hold target-system
  credentials; the gate does not.
- Object-state statements are short-lived and signed. `unknown` is a state, not
  a clean state.
- The gate reads object state only when the action requires it. A connector
  outage denies actions that require object state.

## Known limits

- Phase 3 ships self and launcher adapters. Platform and hardware adapters
  (container runtime, TPM, secure enclave) are later.
- The GitHub connector is exercised against local GitHub-shaped fixtures, not
  the live GitHub API. The CLI reads `GITHUB_TOKEN` from the environment.
- Connectors are synchronous and uncached.
- The authority and gate pin attestation and connect keys by trust store. Key
  rotation uses the same core key-id model.
- There is still no Open Refinery integration.

## Next phase

Phase 4 integrates the suite into Open Refinery:

- map harnesses to principals, accounts, definitions, instances, and grants;
- issue a credential at harness launch with launcher attestation;
- run the gate in the pre-action authorize seam, first in shadow mode;
- write receipts to the Open Refinery audit log;
- build the two-state drift fixture with the real registry and gate;
- produce the cells 6/7 evidence bundle.
