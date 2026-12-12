# Agent Trust security audit

**Scope:** `agent-trust/v0.1` profile, schemas, conformance fixtures, and the Python
reference implementation in this repository.

**Status:** pre-release. This audit is a design and implementation review, not a
third-party penetration test or a formal certification.

**Method:** threat modeling, manual review of the signed-object paths, review of
the gate verification order, adversarial tests, the conformance suite, and the
end-to-end demo.

**Evidence at the time of this audit:**

- `uv run pytest`: 376 passed.
- `uv run agent-trust-conformance run`: 141 passed.
- `uv run agent-trust demo`: 25 checks, `ML-DSA-65`, `ok: true`.
- `uv run agent-trust demo --crypto-mode ml-dsa-87`: 25 checks, `ML-DSA-87`,
  `ok: true`.
- `uv build`: `agent_trust-0.1.0` source and wheel.

## 1. What is being protected

| Asset | Why it matters |
|---|---|
| Authority private key | Can issue any credential or grant |
| Registry private key | Can sign false current facts |
| Gate private key | Can sign false allow/deny receipts |
| Agent instance private key | Can prove possession as the instance |
| Attestation private key | Can claim a definition and strength |
| Connector private key | Can claim target object state |
| Gate state | Replay and rollback protection |
| Evidence log | Audit trail for allow and deny |
| Trust anchors | The roots of every verification |

## 2. Threat model

The audit assumes an attacker can:

- control the agent process and everything it can write;
- send arbitrary credential, grant, proof, snapshot, attestation, object-state,
  and receipt bytes;
- replay any previously valid object;
- observe and modify network traffic;
- compromise one or more signing keys, but not all of them;
- operate a malicious registry, connector, or foreign issuer;
- obtain read or write access to the evidence database;
- cause denial of service by withholding a dependency or flooding the gate.

The audit does **not** assume the attacker can:

- break ML-DSA-65 or ML-DSA-87;
- break SHA-256;
- read keys held in an HSM, KMS, or a separate process that the attacker does
  not control;
- forge a signature without the key;
- modify the verifier process or its pinned trust anchors.

## 3. Trust boundaries

```text
agent process
  |  proof, credential, grant (untrusted input)
  v
agent sidecar  -- private key, never exported
  |
  |  proof
  v
gate process  -- trust anchors, receipt key, persistent replay state
  |  snapshot request
  v
registry process -- registry key
  |
  |  snapshot
  v
gate  -- verifies, decides, signs
  |
  +--> connector -- object-state key
  |
  +--> policy    -- PDP
  |
  +--> evidence  -- verifies gate receipt, append-only chain
```

The gate must run outside the agent's write scope. If the agent can write the
gate binary, its trust anchors, its state database, or its evidence database,
the trust claim fails. This is a deployment property; no file format can prove
it.

## 4. Signed object inventory

| Object | Signer | Key | Freshness | Replay/rollback control |
|---|---|---|---|---|
| Credential | Authority | Issuer key | `iat`/`exp` | Time window |
| Grant | Authority | Issuer key | `iat`/`exp` | Parent chain, current registry record |
| Registry snapshot | Registry | Registry key | `iat`/`exp`, `max_age`, `max_ttl` | Version, root, persistent last-seen |
| Proof | Instance | Instance key | `iat`/`exp`, nonce | Persistent nonce store |
| Attestation | Attestation adapter/root | Attestation key | `iat`/`exp`, definition digest | Instance and strength binding |
| Object state | Connector | Connector key | Short TTL | Object and time binding |
| Receipt | Gate | Gate key | `iat`/`exp` | Evidence chain, expected gate id |

## 5. Findings

Severity uses a simple scale: **Critical** breaks the trust claim; **High**
enables a realistic bypass or loss of auditability in a production deployment;
**Medium** weakens defense in depth or requires a specific deployment mistake;
**Low** is hardening.

### 5.1 Fixed during this audit

| ID | Severity | Finding | Resolution | Evidence |
|---|---|---|---|---|
| F-01 | Critical | Gate replay and rollback state was process-local. A restart reopened nonce replay and old-snapshot acceptance. | Added `GateStateStore` with SQLite nonce and last-seen tables. The CLI always configures it. The library keeps an in-memory fallback only for unit tests. | `tests/gate/test_state.py`, CLI integration tests |
| F-02 | Critical | A signed grant was optional. The gate could derive effective scope from a mutable registry record alone. | `GateConfig.require_signed_grant` defaults to `True`. The CLI requires a signed grant and verifies it against the credential grant and account ceiling. | `tests/gate/test_gate.py`, `tests/cli/test_gate_cli.py` |
| F-03 | High | The gate did not bind the credential issuer or the registry id. A key from another configured issuer or registry could pass. | Added `issuer_id` and `registry_id` to `GateConfig` and checks in the gate. The CLI sets both. | `src/agent_trust/gate/gate.py`, CLI config |
| F-04 | High | The CLI authority and gate did not require attestation evidence. A credential could assert `launcher` without measured evidence. | `AuthorityConfig.require_attestation_evidence=True` and `GateConfig.require_attestation_evidence=True`; the CLI also sets `min_attestation=launcher`. | `tests/cli/test_cli.py`, `tests/cli/test_gate_cli.py` |
| F-05 | High | The evidence store did not bind receipts to the expected gate. A receipt from another pinned gate could be appended. | `EvidenceStore(expected_gate_id=...)` checks on append and verify. The CLI sets it to the local gate id. | `tests/evidence/test_evidence.py`, `src/agent_trust/evidence/store.py` |
| F-06 | High | Two evidence writers could read the same last hash and fork the chain. | `EvidenceStore.append` uses `BEGIN IMMEDIATE` and a `busy_timeout`, so the read of the last hash and the insert are one serialized transaction. | `src/agent_trust/evidence/store.py`, evidence tests |
| F-07 | High | The initial core did not enforce the ML-DSA-only policy. | Added ML-DSA-65/87 enforcement, `TrustStore.required_algs`, algorithm policy tests, and ML-DSA conformance vectors. | `tests/core/test_crypto.py`, `spec/fixtures/pq.json` |
| F-08 | High | `set_last_seen` could overwrite a newer version with an older one under concurrent gate processes. | `set_last_seen` runs in `BEGIN IMMEDIATE`, rejects a lower version as `registry_rollback`, and rejects a different root at the same version as `registry_equivocation`. | `tests/gate/test_state.py` |
| F-09 | High | Definition publisher signatures were not verified. A compromised registry could substitute a definition digest. | Added `publisher_key` and `publisher_signature` to the definition record, a publisher signing helper, `verify.definition_publisher`, authority and gate enforcement, a pinned publisher store in the CLI, and conformance cases. | `tests/core/test_publisher.py`, `spec/fixtures/pq.json`, `tests/gate/test_gate.py` |
| F-27 | High | Evidence had no signed checkpoint, so tail truncation was invisible. | Added `CheckpointPayload`, `verify.checkpoint`, `EvidenceStore.signed_checkpoint`, checkpoint-aware verification and export, CLI `evidence checkpoint`, and `--checkpoint-file` verification. An external anchor remains a deployment hook. | `tests/evidence/test_evidence.py`, `tests/cli/test_gate_cli.py` |
| F-28 | High | Local key files were plaintext by default. | Added the `KeyCustody` protocol, `CustodySigner`, encrypted `agent-trust-key.v1` files with scrypt and AES-256-GCM, and optional passphrase loading in the CLI. HSM/KMS adapters still fit the same protocol. | `tests/core/test_custody.py`, `tests/cli/test_gate_cli.py` |
| F-29 | High | The registry had no network transport security. | Added TLS server and client adapters with TLS 1.2+, pinned CA, optional client certificates, and CLI flags. The Unix socket remains local-only. | `tests/registry/test_tls.py` |
| F-30 | High | The gate trusted a caller-supplied input hash. | Added `PolicyEnforcementPoint`, which computes the input hash from the real bytes before calling the gate. The deployment must run the PEP outside the agent's write scope. | `tests/gate/test_pep.py` |
| F-31 | High | Attestation strength was only an adapter assertion. | Added `HardwareQuotePayload`, `verify.hardware_quote`, gate support with nonce/definition/instance binding, a vendor-root verifier interface, and conformance cases. A real TPM or vendor quote parser remains a deployment adapter. | `tests/gate/test_gate.py`, `spec/fixtures/pq.json` |
| F-32 | Medium | Trust-anchor rotation was manual and had no signed metadata. | Added `AnchorEntry`, `TrustAnchorSetPayload`, `verify.trust_anchor_set`, `core.anchors.trust_store`, conformance cases, and schema. | `tests/core/test_anchors.py`, `spec/fixtures/pq.json` |

### 5.2 Open findings

#### F-09R — Publisher signature is opt-in in library defaults (Medium)

The publisher signature is implemented and the CLI requires it with a pinned
publisher key. The library config defaults `require_publisher_signature=False`
so existing integrations can adopt the field without a breaking change.

**Impact:** A library deployment that does not enable the check still trusts the
registry operator for definition records.

**Recommendation:** Production and cross-domain deployments must set
`require_publisher_signature=True` and pass a `publisher_store`. A future profile
can make the strict setting the default.

#### F-10R — Key custody is local by default (Medium)

The CLI now supports encrypted key files and the `KeyCustody` interface, but the
default local deployment still runs several keys in one process. The demo is not
a production key store.

**Impact:** An attacker who compromises the OS user or the state directory gets
every key. The signatures are then valid; the chain cannot distinguish the
attacker from the operator.

**Recommendation:** Production deployments must use an HSM, KMS, keychain, or
separate processes with distinct OS identities. The agent sidecar's private key
must never be readable by the agent process. The reference CLI is a local
demonstration, not a production key store.

#### F-11R — The local Unix socket has no TLS (Low, local-only)

The registry Unix socket is mode `0600` and intended for a single local user. A
TLS server and client adapter now exists for network deployment, including
optional client certificates. The local socket must not be exposed.

**Impact:** If the socket is exposed to another user, a container network, or a
network proxy, an attacker can read or write registry state.

**Recommendation:** Do not expose the local socket. For network deployment, use
TLS with peer authentication, an operator identity, and request authorization.
This is a deployment requirement, not a change to the signed objects.

#### F-12R — A real vendor quote parser is still required (Medium)

The gate can verify a vendor-signed hardware quote with a pinned vendor root and
bind its definition, instance, and proof nonce. A real TPM, Secure Enclave, or
cloud vendor deployment must still supply the vendor-specific quote parser and
root.

**Impact:** A deployment that treats `hardware` as hardware-backed without
replacing the adapter overstates its assurance.

**Recommendation:** Keep `self` and `launcher` for the reference adapter. For
`platform` and `hardware`, use a verifier rooted in the platform or hardware
vendor, pin the vendor root, and bind the nonce and environment. The evidence
format already carries the fields.

#### F-13R — The deployment must use the PEP (Medium)

`PolicyEnforcementPoint` computes the input hash from real bytes, but the gate
still cannot prove which process built the request. The deployment must run the
PEP outside the agent's write scope.

**Impact:** The receipt binds the wrong input; the audit trail is misleading.

**Recommendation:** The policy enforcement point or gateway must compute the
action, resource, and input hash from the actual request, outside the agent's
write scope. The gate must not accept a request assembled by the agent. This is
a deployment requirement and should be stated in every integration profile.

#### F-14R — External anchor publication is deployment-specific (Low/Medium)

Evidence checkpoints are now signed and can be verified against the local chain.
Publishing them to a transparency log or another durable external anchor remains
a deployment choice.

**Impact:** Truncation or selective deletion is not detectable from the local
store alone.

**Recommendation:** Add a signed checkpoint (gate key or a separate auditor key)
and publish it to a durable external anchor, a transparency log, or a customer
audit system. This is planned for v0.2.

#### F-15 — Policy context is not hashed into the receipt (Medium)

The gate passes `request`, verified claims, and `policy_context` to the policy
adapter. The receipt records the decision, reason, and obligations, but not a
hash of the policy context or the PDP identity/version.

**Impact:** An auditor cannot reconstruct exactly what the PDP saw.

**Recommendation:** Add `policy_context_hash`, `pdp_id`, and `pdp_version` to the
receipt, or log them alongside the receipt in a signed deployment record.

#### F-16R — Anchor rotation still needs an operator runbook (Low)

Signed anchor sets record active, expiring, revoked, and successor keys, and a
verifier builds a store at the decision time. The operator still owns the
overlap windows, publication, and revocation process.

**Impact:** Rotation is an operational risk; a stale pin can outlive a
compromised key.

**Recommendation:** Define a signed trust-anchor metadata object with
`not_before`, `not_after`, `successor`, and `revoked` fields. Keep the current
manual pin as the root of trust.

#### F-17 — Hash profile is SHA-256 (Medium for CNSA profiles)

Key ids, entity hashes, Merkle nodes, and the evidence chain use SHA-256.
ML-DSA-87 and CNSA 2.0 deployments may require SHA-384 or SHA-512.

**Impact:** A high-assurance profile may not meet its hash requirement.

**Recommendation:** Add a profile that uses SHA-384/512 for hashes and domain
separation, while keeping the v0.1 vectors for interoperability. Do not silently
change the hash inside an existing payload type.

#### F-18 — Parent grants in a chain are registry records, not signed envelopes (Medium)

The gate verifies the child signed grant. For parent links, it reads the parent
record from the signed registry snapshot and re-checks the delegation rules.
This is intentional: the registry is the current source of truth. But it means
the chain relies on the registry operator for parent facts.

**Impact:** A compromised registry can misstate a parent's current scope or
status. The child signed grant still proves the original delegation from the
issuer.

**Recommendation:** For cross-domain chains, carry the signed parent grant
envelopes and verify them in addition to the registry records. Treat the
registry record as current state and the signed envelope as original authority.

#### F-19 — Object state is one object and one connector (Medium)

The gate checks one `object_ref` per action. The connector is trusted for the
target's state within the statement TTL. There is no batch check, no inclusion
proof across objects, and no transparency for connector statements.

**Impact:** Multi-object actions need multiple gate calls or a composite object
ref. A compromised connector can lie within its TTL.

**Recommendation:** Define a batch object-state statement or a Merkle root over
a target set. Pin connector keys per target domain. Keep the TTL short.

#### F-20 — The caller supplies the clock (Medium)

Core never reads a clock. The CLI and socket adapter read the wall clock at the
edge. A deployment must supply a trusted, monotonic-enough clock.

**Impact:** A skewed or attacker-controlled clock can widen or narrow time
windows.

**Recommendation:** Run the gate with a trusted time source and bound clock
skew. Record the gate's `now` in the receipt, which it already does.

#### F-21 — Resource names are not normalized by the standard (Medium)

Scope matching uses string patterns. The target system and the grant must agree
on the resource name. A mismatch in case, encoding, or path normalization can
produce a wrong allow or deny.

**Impact:** A resource alias can bypass or over-block a scope.

**Recommendation:** Define canonical resource names per connector and test them
in conformance. Normalize before matching, but never normalize in a way that
changes the target identity.

#### F-22 — The receipt does not contain the full input (Low)

The receipt contains the input hash, not the input. This is intentional to avoid
leaking data. An auditor needs the input or a separately protected log to
reconstruct the action.

**Recommendation:** Keep the hash. Provide a protected request log or a
confidential evidence bundle for auditors who need the bytes.

#### F-23 — SQLite is local and not replicated (Low for integrity, Medium for availability)

Gate state and evidence are SQLite databases. The hash chain protects integrity;
the database file is a single point of availability. There is no replication or
backup protocol in v0.1.

**Impact:** Disk loss loses evidence and replay state.

**Recommendation:** Back up the gate state and evidence with the same rigor as
the audit log. Use the store interface for a replicated backend in production.

#### F-24 — Python memory and key zeroization (Low)

Python does not guarantee memory zeroization. Key material can live in process
memory longer than expected.

**Recommendation:** Keep keys in an HSM/KMS or a separate process. Do not log or
serialize key material. Treat process memory as untrusted after a compromise.

#### F-25 — Dependency and algorithm validation (Medium)

The implementation uses `cryptography` for ML-DSA. FIPS validation and vendor
implementation assurance depend on the deployment's library and provider.

**Impact:** A non-validated implementation may not meet a regulatory profile.

**Recommendation:** For FIPS/CNSA deployments, use a validated provider and
document the module version. Add an allowlist of algorithms and providers.

#### F-26 — Denial-of-service surface (Low)

The gate has no rate limit. A flood of invalid proofs or snapshots can consume
CPU or fill the nonce table. SQLite has a `busy_timeout`, but a sustained flood
can still deny service.

**Recommendation:** Put the gate behind a rate limiter and a request size limit.
Expire nonces aggressively and monitor the state store.

## 6. Adversarial tests

The repository includes tests for the main bypass classes:

| Test area | Examples |
|---|---|
| Envelope | Tampered payload, wrong key, unknown algorithm, algorithm swap, wrong payload type, non-empty `crit`, malformed envelopes |
| ML-DSA policy | ML-DSA-65/87 roundtrip, wrong algorithm, algorithm confusion |
| Credential | Expired, not yet valid, wrong issuer, wrong definition digest |
| Proof | Wrong key, wrong action/resource/input hash, replay, expired |
| Snapshot | Stale, rollback, equivocation, wrong registry, bad Merkle proof |
| Delegation | Scope widen, depth exceeded, expiry exceeded, parent revocation |
| Attestation | Missing evidence, digest mismatch, instance mismatch, strength mismatch, below minimum |
| Object state | Suspended, revoked, unknown, stale, connector outage, wrong object |
| Receipt | Tampered receipt, wrong gate, chain break, bundle tamper, duplicate id |
| Gate state | Nonce persistence, nonce expiry, last-seen persistence, rollback race, equivocation race |
| Evidence checkpoint | Signed checkpoint matches head, truncation detected, tamper detected |
| Key custody | Encrypted roundtrip, wrong passphrase, plaintext compatibility, custody signer |
| TLS | CA pinning, client certificate accepted, missing client certificate rejected |
| PEP | Hash computed from bytes, proof for another input denied |
| Hardware quote | Valid vendor quote, tampered quote, wrong nonce, wrong definition |
| Publisher | Valid signature, missing signature, tampered digest, wrong key |

## 7. Residual risk summary

| Risk | Severity | Status | Required action |
|---|---|---|---|
| Definition publisher substitution | High | Fixed in CLI; opt-in in library | Enable `require_publisher_signature` and pin publisher keys |
| Local key files / single process | Medium | Encrypted files and custody interface; HSM/KMS still required | Use an HSM, KMS, keychain, or separate process |
| Local socket without TLS | Low | TLS adapter exists; local socket is local-only | Do not expose the Unix socket |
| Attestation strength is not hardware-backed | Medium | Vendor quote verifier exists; vendor parser still required | Add a TPM/SE/cloud vendor adapter |
| Caller controls input hash | Medium | PEP helper exists | Run the PEP outside the agent's write scope |
| Evidence truncation | Low/Medium | Signed checkpoints; external anchor optional | Publish checkpoints to an external anchor |
| Policy context not recorded | Medium | Open | Hash and PDP identity in receipt |
| Trust-anchor rotation | Medium | Signed anchor sets implemented; operator runbook remains | Define the rotation windows and revocation process |
| SHA-256 only | Medium | Open | SHA-384/512 profile |
| Parent chain relies on registry | Medium | Open | Carry signed parent grants for cross-domain |
| Object-state single object | Medium | Open | Batch/root statement |
| Clock source | Medium | Open | Trusted time, bounded skew |
| Resource normalization | Medium | Open | Canonical resource rules per connector |
| SQLite availability | Low/Medium | Open | Backup/replication |
| Python memory | Low | Open | External key custody |
| Dependency validation | Medium | Open | Validated provider profile |
| DoS surface | Low | Open | Rate limit, size limit, monitoring |

Fixed during the audit: F-01 through F-09 and F-27 through F-32 in section 5.1.

## 8. Deployment requirements

A production deployment is not conformant with this audit unless all of these
are true:

1. New objects use ML-DSA-65 or ML-DSA-87; no other algorithm is enabled.
2. Authority, registry, gate, agent, attestation, and connector keys are separate
   and held outside the agent's write scope.
3. The gate runs outside the agent's write scope and accepts no request built by
   the agent.
4. The policy enforcement point computes the action, resource, and input hash
   from the real request.
5. The gate uses persistent state on durable, access-controlled storage.
6. The evidence store is append-only, backed up, and anchored by a signed
   checkpoint or an external log.
7. Every network hop uses TLS with peer authentication.
8. Trust anchors are pinned out of band; signed anchor sets are used for
   rotation, expiry, successor, and revocation, with an operator runbook.
9. Attestation strength is backed by a real measurement root; `hardware` is not
   a label.
10. The deployment is monitored for replay, rollback, equivocation, evidence
    chain breaks, and dependency outages.

## 9. Conclusion

Agent Trust's core chain is coherent: immutable credentials, mutable signed
snapshots, publisher-bound definitions, a fail-closed gate, persistent replay
state, and signed receipts. The critical state, grant, and publisher findings
found during this audit are fixed and tested.

It is **not production-ready** as a standalone security boundary. The remaining
work is deployment-specific: HSM/KMS custody, a vendor quote parser, an external
evidence anchor, and an operator runbook for trust-anchor rotation. Publisher
signatures, encrypted local keys, TLS/mTLS, signed checkpoints, the PEP helper,
and hardware-quote verification are implemented and tested. Each open item is
listed in the AAIF proposal and the v0.2 roadmap.
