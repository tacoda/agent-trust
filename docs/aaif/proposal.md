# Agent Trust: verifiable authority and dynamic trust for autonomous agents

**Status:** public draft `agent-trust/v0.1` for AAIF Identity & Trust working group
review.

**License:** Apache-2.0 code; documentation and schemas intended for CC-BY-4.0.

## 1. Summary

Agent Trust is a proposed open standard for the trust decision an autonomous
agent faces at an action boundary. It defines how authority is delegated, how
current state is established, and how a verifier decides whether to trust an
action now. It consumes identity credentials from an identity provider; it does
not replace the identity provider. It defines:

- a canonical signed envelope with ML-DSA-65/87 signatures;
- five layers: principal, account, definition, instance, and grant;
- signed credentials and grants from an authority;
- signed registry snapshots and signed trust-anchor rotation sets;
- proof of possession, attestation evidence, vendor-signed hardware quotes, and
  object-state statements;
- an ordered, fail-closed gate that binds one action to all of the above;
- publisher-bound definitions with a signed definition id and digest;
- signed allow and deny receipts with an append-only evidence chain;
- a conformance suite with fixed bytes and expected verdicts.

Agent Trust is a layer, not another agent protocol. MCP, A2A, Agent Skills,
AGENTS.md, Open Responses, OpenEnv, OpenSandbox, Agent Router, agentgateway, and
Goose can carry or enforce its signed objects. Agent Trust answers under whose
authority the agent acts, what is allowed now, what is actually running, and why
the verifier should believe it.

## 2. Motivation

Autonomous agents cross organization, runtime, model, and tool boundaries. The
receiving side rarely has a durable answer to four questions:

1. Which human or organization is accountable for this agent? An identity
   provider answers this part.
2. Which durable agent account and definition are running?
3. What is the agent allowed to do *now*?
4. Why should this verifier believe the answer?

Identity providers answer the first question. Agent Trust makes the other three
decidable at the action boundary.

Today's usual answers fail in four predictable ways.

### 2.1 Self-description is not identity

An agent can claim a name, a role, or a capability string in a prompt, a tool
call, or an MCP server card. A claim is data. It is not a binding to an
accountable principal, a key, or a definition.

### 2.2 A signature is not current truth

A signature proves origin at signing time. It does not prove that the account is
still active, that the grant is still valid, that the definition has not
changed, or that the target object is still available. A valid credential can
authorize an action that the organization has already revoked.

### 2.3 Static allowlists do not express delegation

Agent-to-agent work is delegated work. A parent agent must be able to grant a
subset of its authority to a child, bound by expiry, depth, budget, and target
constraints, and it must be able to revoke the child without reissuing every
credential. A flat allowlist cannot express that graph.

### 2.4 Relevance is not authority

A retrieved document, a tool result, a prompt, or a model output can be relevant
and can also be hostile. Identity binds the agent that acts; it does not
validate the content that influenced it. A gate must enforce authority at the
action boundary, not at the point where content was read.

## 3. Scope

### 3.1 In scope

- Signed authority and trust objects for agents. Identity credentials are an
  input.
- Delegation with decidable attenuation and cascade revocation.
- Dynamic trust through versioned, signed registry snapshots.
- Cross-domain verification with pinned trust anchors.
- Permission flow at tool, agent, and gateway boundaries.
- Receipts and evidence for allow and deny decisions.
- Conformance vectors for independent implementations.

### 3.2 Out of scope

- A new identity provider or a replacement for an existing one.
- A certificate authority or public key infrastructure.
- A global agent registry or discovery service.
- A transport protocol.
- A model API or prompt format.
- A sandbox or runtime isolation mechanism.
- A general policy engine.
- A content safety or prompt-injection classifier.
- A human identity provider.
- A hosted product.

These are components that use Agent Trust, or that Agent Trust composes with. Agent Trust
does not replace them.

## 4. Working group priorities

### 4.1 Portable identity as an input

Agent Trust does not define a new identity provider. It consumes a portable
credential from one. The credential is a signed JSON object that binds an
instance public key to:

- a principal (the accountable party);
- an account (the durable agent account);
- a definition (model, prompt, tools, harness, and configuration digest);
- an instance (the running process);
- a grant (the delegated authority).

The object is canonical bytes, not a runtime handle. Any runtime can carry it;
any verifier can check it. The key is ML-DSA-65 or ML-DSA-87; the key id is a
hash of the public key. Only ML-DSA-65 and ML-DSA-87 are accepted. The
credential is the identity input to the trust decision, not the decision
itself.

Portability does not mean global trust. A verifier accepts a foreign credential
only after an out-of-band pin of the issuer key, the registry key, and the
applicable policy.

### 4.2 Dynamic trust

A credential is immutable. Current facts live in a registry that signs versioned
snapshots. A snapshot carries:

- a monotonically increasing version;
- an issue time, expiry, and maximum age;
- the Merkle root of the entity set;
- per-entity inclusion proofs;
- the registry key id and signature.

The gate enforces freshness, maximum TTL, a caller-supplied minimum version,
rollback detection against the last-seen version, and equivocation detection
against the last-seen root. A stale or replayed snapshot is a denial, not a
warning. Gate state persists across restarts.

This is the core dynamic-trust mechanism: trust is re-derived at action time
from a fresh signed snapshot, not cached from a one-time enrollment.

### 4.3 Delegation protocols

A grant is a signed object with:

- `issuer`, `subject`, `account`, `parent`, and `id`;
- a capability scope;
- a budget;
- an issue and expiry time;
- a maximum depth;
- a `delegable_to` list;
- a minimum registry version;
- a nonce and signature.

The scope grammar is hierarchical. Actions are dot-separated names; resources
are URI-shaped with `*` and `**`. Coverage and subset are decidable. A child
scope must be a subset of its parent. A wildcard action requires a wildcard
resource at the same or higher level. The effective scope is the intersection of
the signed grant, the registry grant record, and the account ceiling.

A chain checks the parent link, expiry, depth, budget subset, `delegable_to`,
and minimum registry version on every action. A revoked, suspended, expired, or
narrowed parent invalidates the child without a second revocation call. This is
cascade revocation by derivation, not by a fan-out notification.

### 4.4 Cross-domain trust

Registries are organization-specific. There is no global authority. Cross-domain
identity is an input; the output is a local trust decision with evidence. A verifier
pins:

- issuer keys for credentials and grants;
- registry keys for snapshots;
- gate keys for receipts;
- attestation roots for launch and platform evidence;
- connector keys for object state.

A cross-domain grant names a subject in the receiving domain. The receiving gate
resolves the subject in its own registry, verifies the foreign issuer's
signature, checks the chain and scope, and applies local policy. The result is a
receipt that the next party can verify.

This model supports federation without a single global enrollment authority. It
also makes the trust decision explicit: which anchors are pinned, for which
domains, and until when.

### 4.5 Permissions flow across agent-to-agent interactions

A typical A2A flow:

```text
Agent A (domain A)                     Agent B (domain B)
  credential A                           credential B
  grant A -> B                           gate B
  proof A                                receipt B
        |                                     ^
        |  signed credential, grant, proof    |
        +-------------------------------------+
                    A2A message
```

1. A holds a credential from authority A and a grant that allows a delegated
   action to B.
2. A creates a proof of possession over the action, resource, input hash, and
   credential.
3. A sends the credential, grant, proof, and any attestation evidence to B.
4. B's gate pins A's issuer and registry keys, verifies the credential, proof,
   grant, delegation chain, and current registry state.
5. B resolves its own account and policy for the action.
6. B emits a signed receipt for allow or deny.
7. If B delegates further to C, C receives B's grant and can verify the whole
   chain to A.

The same pattern applies at an MCP tool boundary, an agentgateway route, an
OpenEnv action, or an OpenSandbox call. The protocol carries the bytes; Agent
Trust defines what they mean and how to verify them.

## 5. Object model

| Object | Purpose | Signed by | Mutable | Freshness |
|---|---|---|---|---|
| Credential | Bind instance key to principal, account, definition, instance, grant | Authority | No | `iat`/`exp` |
| Grant | Delegated authority with scope, budget, depth, targets | Authority | No | `iat`/`exp` |
| Registry snapshot | Current entity records and Merkle root | Registry | Yes | version, `max_age`, `max_ttl` |
| Proof | Possession and binding to one action | Instance key | No | `iat`/`exp`, nonce |
| Attestation | What is actually running | Launcher, platform, or hardware | No | `iat`/`exp`, definition digest |
| Hardware quote | Vendor-rooted measurement and nonce | Vendor root | No | `iat`/`exp`, definition, instance, nonce |
| Object state | Target is active/suspended/revoked | Connector | Yes | short TTL |
| Definition publisher | Publisher approved this definition digest | Publisher | No | Signature over id and digest |
| Receipt | Gate decision and evidence | Gate | No | `iat`/`exp` |

### 5.1 Identity layers

- **Principal**: the accountable human or organization identity.
- **Account**: the durable agent account owned by a principal.
- **Definition**: the model, prompt, tools, harness, and configuration, bound by
  a digest.
- **Instance**: one running process with its own key.
- **Grant**: the authority delegated to the account or instance.

A definition digest is not a security boundary by itself. The authority and gate
require attestation evidence that binds the digest to the running instance. The
publisher also signs the definition id and digest. The registry stores the
publisher key and signature, and the gate can pin the publisher key so a
registry operator cannot silently substitute a different definition.

### 5.2 Two source contracts

- **Authority contract**: immutable credentials and grants. A credential says
  what was true when it was signed. It is not a directory.
- **Registry contract**: mutable facts. A registry signs versioned snapshots. It
  does not issue credentials.

A certificate authority cannot serve as the mutable directory. Revoke-and-reissue
is correct CA behavior; it is not a directory.

## 6. Gate and receipts

The gate answers one question: allow or deny this action now, with evidence. It
runs the checks below in order and fails closed.

1. Credential signature and time window.
2. Proof of possession and binding to the action, resource, input hash, and
   credential.
3. Proof nonce replay, using persistent state.
4. Snapshot signature, freshness, version, rollback, and equivocation.
5. Snapshot integrity and inclusion proof.
6. Principal, account, definition, instance, and grant bindings.
7. Definition publisher signature, when required.
8. Attestation strength and evidence, plus a vendor-rooted hardware quote when
   required.
9. Delegation chain and attenuation.
10. Effective scope.
11. Object state, when policy requires it.
12. Policy decision.
13. Signed receipt and evidence append.

The receipt contains the credential hash, action, resource, input hash, registry
version, Merkle root, decision, reason, and timestamp. It is signed by the gate
and appended to an append-only hash chain. An auditor can verify a receipt,
verify the chain, and export a bundle. Trust anchors stay with the auditor.

The verifier runs outside the agent's write scope. This is a deployment
property; no file format can prove it. The profile states it because it is part
of the trust claim.

## 7. Interoperability profiles

### 7.1 MCP

An MCP client or server can attach an Agent Trust credential, proof, and grant to a
tool call. The receiving side checks the objects before executing the tool and
emits a receipt. MCP carries the call; Agent Trust supplies the caller's identity,
authority, and evidence.

### 7.2 A2A

A delegating agent sends its credential, grant, and proof. The receiving agent
verifies the chain at its own gate. A2A carries the message; Agent Trust supplies
the signed chain and the cross-domain trust decision.

### 7.3 Agent Skills

A skill declares required actions and resources. The grant and gate enforce
them. The definition digest binds the skill bundle that is actually running.

### 7.4 AGENTS.md

Project instructions describe behavior. AGENTS.md is content. Agent Trust binds the
definition that carries the instructions to a signed digest; it does not treat
prose as authority.

### 7.5 Open Responses

Model responses are output. Agent Trust binds the model definition and runtime
instance. It does not validate response content or safety.

### 7.6 OpenEnv

Environment actions can be gated with the same credential, proof, grant, and
receipt chain. The environment adapter supplies object state for the target.

### 7.7 OpenSandbox

A sandbox is an enforcement point. Agent Trust supplies the identity and authority
context. The sandbox supplies isolation. A sandbox policy that ignores Agent Trust
is a deployment choice, not a protocol conflict.

### 7.8 Agent Router

A router can route on verified claims: principal, account, definition,
assurance level, and current grant. It must not route on self-asserted labels.

### 7.9 agentgateway

A gateway can call the same gate contract, emit receipts, and enforce object
state at the network edge. Agent Trust does not define the gateway's routing or
proxy behavior.

### 7.10 Goose

An agent runtime can use the Agent Trust sidecar for key custody and proofs and
place the gate at tool boundaries. The runtime keeps its own execution model.

## 8. Security requirements

The standard is security-critical. The following are requirements, not
recommendations.

1. **Algorithms.** New objects use ML-DSA-65 or ML-DSA-87. No other signature
   algorithm is supported. RSA, hybrid, and keyset envelopes are out of scope.
2. **Policy binding.** A trust store carries the algorithms it accepts. An
   algorithm cannot be swapped under a pinned key id.
3. **Persistent replay state.** Gate nonces and last-seen snapshot versions and
   roots survive restart.
4. **Signed grants.** The gate verifies a signed grant; a registry record alone
   is not sufficient.
5. **Issuer and registry binding.** The gate checks the expected issuer and
   registry ids, not only the signature.
6. **Definition publisher binding.** The gate verifies a publisher signature over
   the definition id and digest, and pins the publisher key where policy requires
   it.
7. **Attestation evidence.** When required, evidence must bind the current
   definition digest, instance, and strength. A missing or mismatched evidence
   is a denial. A hardware quote must verify against a pinned vendor root and
   bind the definition, instance, and proof nonce.
8. **Object state.** A suspended, revoked, unknown, stale, or unreachable target
   is a denial.
9. **Key custody.** Production keys live in an HSM, KMS, keychain, or separate
   process. The agent private key is never exported.
10. **Transport.** Network transport uses TLS with peer authentication. A local
   Unix socket is `0600`.
11. **Evidence.** Receipts are signed and chained. Production deployments
    should add signed checkpoints or an external transparency anchor.
12. **Clock.** Core never reads a clock. The caller supplies `now`; skew is
    explicit and bounded.
13. **Fail closed.** Any missing check, unreachable dependency, or unknown
    critical extension is a denial.

The repository audit records the threat model, fixed findings, and residual
risks. See [`../security-audit.md`](../security-audit.md).

## 9. Conformance

The conformance suite is the byte-level contract. It contains 141 cases across:

- canonical JSON;
- scope coverage, subset, and effective scope;
- Merkle roots and inclusion proofs;
- envelope signatures, including ML-DSA-65/87 valid, tampered, algorithm-swap,
  policy-rejection, and untrusted-key cases;
- every signed payload type under ML-DSA, including credentials, grants,
  snapshots, proofs, receipts, object state, attestation, definition publisher
  signatures, and hardware quotes;

A second implementation does not need the Python package. It needs:

1. a strict AT-CJ encoder and parser;
2. ML-DSA-65 and ML-DSA-87 verification;
3. the payload models, including publisher and hardware-quote payloads;
4. the scope and Merkle rules;
5. a clock supplied by the runner.

If it passes the fixtures and produces the same denial codes, it conforms to the
byte-level contract.

## 10. Deliverables and roadmap

| Deliverable | Status |
|---|---|
| Profile `agent-trust/v0.1` | Public draft |
| JSON schemas | Public draft |
| Conformance fixtures, 141 cases | Public draft |
| Python reference implementation | Public draft |
| AAIF proposal | This document |
| Security audit | Public draft |
| Publisher-signed definitions | Implemented in the reference; CLI requires; v0.2 makes it the library default |
| Signed evidence checkpoints | Implemented; external anchor is deployment-specific |
| TLS/mTLS registry transport | Implemented in the reference adapter |
| Encrypted key files and custody interface | Implemented; HSM/KMS adapters fit the interface |
| Vendor-signed hardware quotes | Implemented; vendor parser is deployment-specific |
| Signed trust-anchor rotation sets | Implemented; operator runbook remains |
| Key rotation and revocation operator runbook | Proposed for v0.2 |
| Resource-name normalization rules | Open for working-group feedback |
| Receipt policy-context binding | Open for working-group feedback |
| FIPS/CNSA profile (ML-DSA-87, SHA-384) | Proposed for v0.2 |

The next 6 to 12 months are in [`ROADMAP.md`](../../ROADMAP.md): publish the
reference release workflow and website, recruit independent implementations and
committers, run pilot integrations, and gather the evidence needed for AAIF
Growth. During Sandbox the project expects periodic public updates and a Growth
checkpoint within twelve months.

### Open questions for the working group

1. Should the WG adopt Agent Trust as the identity/trust layer, a profile under an
   existing project, or a source of requirements for a new project?
2. Which AAIF project should own the credential and grant object model?
3. Should definition publisher signatures be mandatory by default for all
   deployments, or only for cross-domain and high-assurance deployments?
4. Should evidence checkpoints use a transparency log, an external anchor, or a
   signed checkpoint file?
5. Which cross-domain trust anchors should be standardized: organization keys,
   federation metadata, or both?
6. Should the standard define an MCP/A2A attachment format, or leave the
   transport binding to those projects?
7. Which profile should be normative for CNSA 2.0 deployments: ML-DSA-87 with
   SHA-384, or a separate high-assurance profile?

## 11. Governance and licensing

Agent Trust is proposed as a neutral open standard. Project decisions, roles,
maintainer acceptance, and the specification change process are documented in
[`GOVERNANCE.md`](../../GOVERNANCE.md), [`OWNERS.md`](../../OWNERS.md),
[`CONTRIBUTING.md`](../../CONTRIBUTING.md), and
[`spec/CONTRIBUTING.md`](../../spec/CONTRIBUTING.md). Code is Apache-2.0.
Documentation and JSON schemas are intended for CC-BY-4.0 when the profile moves
to a neutral home. On admission the project will adopt the Linux Foundation
technical charter and transfer required project assets. The repository contains
no telemetry. The reference implementation is a test and interoperability aid,
not a required runtime.

## 12. How to review

1. Read the [profile overview](../../spec/README.md) and the
   [envelope](../../spec/02-envelope.md).
2. Run `uv run agent-trust-conformance run` and inspect the fixtures.
3. Run `uv run agent-trust demo` for the full local loop.
4. Review the [security audit](../security-audit.md).
5. File issues for object-model gaps, cross-domain cases, or conformance gaps.
6. Review the [Sandbox thesis](sandbox-thesis.md), [roadmap](../../ROADMAP.md),
   and [governance](../../GOVERNANCE.md).
