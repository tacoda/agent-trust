"""The policy enforcement point.

The gate verifies one action in a fixed order and emits a signed receipt for
allow and deny. It fails closed. It holds trust anchors, a snapshot cache, the
last seen snapshot, a nonce cache, a gate key, and optional policy, object-state,
and evidence adapters.
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from agent_trust.core import crypto, models, verify
from agent_trust.core import scope as scope_mod
from agent_trust.core.deny import DenyReason
from agent_trust.core.errors import AgentTrustError, VerificationError
from agent_trust.gate.adapters import (
    AllowAllPolicy,
    EvidenceSink,
    ObjectStateClient,
    PolicyAdapter,
)
from agent_trust.gate.config import GateConfig
from agent_trust.gate.errors import ReceiptRequired
from agent_trust.gate.state import GateStateStore

CLEAN_GRANT_STATUSES = {"active", "narrowed"}


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str
    message: str
    receipt: dict[str, Any] | None
    claims: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "reason": str(self.reason),
            "message": self.message,
            "receipt": self.receipt,
            "claims": self.claims,
        }


class Gate:
    """Decide one action and emit evidence."""

    def __init__(
        self,
        registry: Any,
        *,
        authority_store: crypto.TrustStore,
        registry_store: crypto.TrustStore,
        key: crypto.KeyPair | str,
        config: GateConfig | None = None,
        policy: PolicyAdapter | None = None,
        object_state: ObjectStateClient | None = None,
        object_state_store: crypto.TrustStore | None = None,
        attestation_store: crypto.TrustStore | None = None,
        hardware_quote_store: crypto.TrustStore | None = None,
        publisher_store: crypto.TrustStore | None = None,
        evidence: EvidenceSink | None = None,
        state_store: GateStateStore | None = None,
    ) -> None:
        self.registry = registry
        self.authority_store = authority_store
        self.registry_store = registry_store
        self.attestation_store = attestation_store
        self.hardware_quote_store = hardware_quote_store
        self.publisher_store = publisher_store
        self.key = key if isinstance(key, crypto.KeyPair) else crypto.keypair_from_private_text(key)
        self.config = config or GateConfig()
        self.policy = policy or AllowAllPolicy()
        self.object_state = object_state
        self.object_state_store = object_state_store
        self.evidence = evidence
        self.state_store = state_store
        self._last_seen: verify.SeenSnapshot | None = None
        self._snapshot_cache: tuple[models.Snapshot, int] | None = None
        self._nonces: dict[str, int] = {}

    @property
    def public_key(self) -> str:
        return self.key.public_text

    @property
    def kid(self) -> str:
        return self.key.kid

    @property
    def trust_store(self) -> crypto.TrustStore:
        return crypto.TrustStore.from_public_key(self.key)

    def __repr__(self) -> str:
        return f"Gate(gate_id={self.config.gate_id!r}, kid={self.kid!r})"

    def authorize(
        self,
        *,
        credential: Mapping[str, Any],
        proof: Mapping[str, Any],
        request: Mapping[str, Any],
        now: int,
        policy_context: Mapping[str, Any] | None = None,
    ) -> Decision:
        """Verify one action and return a decision with a signed receipt."""

        claims: dict[str, Any] = {}
        credential_hash: str | None = None
        account_id: str | None = None
        registry_id: str | None = None
        registry_version: int | None = None
        merkle_root: str | None = None

        try:
            if not isinstance(credential, Mapping) or not isinstance(
                credential.get("payload"), Mapping
            ):
                raise VerificationError(
                    DenyReason.CREDENTIAL_INVALID,
                    "credential must be an envelope with a payload object",
                )
            raw_credential = dict(credential["payload"])
            credential_hash = models.credential_hash(raw_credential)
            credential_model = verify.credential(
                credential,
                self.authority_store,
                now=now,
                skew=self.config.skew,
            )
            if self.config.issuer_id is not None and credential_model.iss != self.config.issuer_id:
                raise VerificationError(
                    DenyReason.CREDENTIAL_INVALID,
                    "credential issuer does not match the configured authority",
                )
            proof_model = verify.proof(
                proof,
                credential=raw_credential,
                request=request,
                now=now,
                skew=self.config.skew,
                max_ttl=self.config.max_proof_ttl,
            )
            self._check_nonce(proof_model.nonce, proof_model.exp, now)

            snapshot = self._read_snapshot(now)
            registry_id = snapshot.registry_id
            registry_version = snapshot.version
            merkle_root = snapshot.merkle_root
            entities = _entities(snapshot)

            account = _require_entity(
                entities, credential_model.sub.account, models.Account, "account"
            )
            principal = _require_entity(
                entities, credential_model.sub.principal, models.Principal, "principal"
            )
            definition = _require_entity(
                entities,
                credential_model.sub.definition
                if _is_entity_id(credential_model.sub.definition)
                else _definition_id_for_digest(entities, credential_model.sub.definition),
                models.Definition,
                "definition",
            )
            instance = _require_entity(
                entities, credential_model.sub.instance, models.Instance, "instance"
            )
            if credential_model.grant is None:
                raise VerificationError(DenyReason.GRANT_INVALID, "credential names no grant")
            grant = _require_entity(entities, credential_model.grant, models.GrantRecord, "grant")
            account_id = account.id

            _require_active(account, now)
            _require_active(principal, now)
            _require_active(definition, now)
            _require_active(instance, now)
            _require_active(grant, now)
            if self.config.require_publisher_signature:
                verify.definition_publisher(definition, self.publisher_store)

            _check_bindings(credential_model, account, principal, definition, instance, grant)
            if not models.attestation_meets(
                credential_model.attestation, self.config.min_attestation
            ):
                raise VerificationError(
                    DenyReason.ATTESTATION_TOO_WEAK,
                    "credential attestation is below the gate minimum",
                )
            attestation_evidence = (
                request.get("attestation") if isinstance(request, Mapping) else None
            )
            if attestation_evidence is not None:
                if self.attestation_store is None:
                    raise VerificationError(
                        DenyReason.ATTESTATION_INVALID,
                        "attestation evidence is not trusted by this gate",
                    )
                measured = verify.attestation(
                    attestation_evidence,
                    self.attestation_store,
                    minimum=self.config.min_attestation,
                    now=now,
                    skew=self.config.skew,
                )
                if measured.definition_digest != definition.digest:
                    raise VerificationError(
                        DenyReason.ATTESTATION_INVALID,
                        "measured definition digest does not match the definition",
                    )
                if measured.instance != instance.id:
                    raise VerificationError(
                        DenyReason.ATTESTATION_INVALID,
                        "attestation evidence names another instance",
                    )
                if measured.strength != credential_model.attestation:
                    raise VerificationError(
                        DenyReason.ATTESTATION_INVALID,
                        "attestation evidence strength differs from the credential",
                    )
                claims["attestation_evidence"] = measured.strength.value
            elif self.config.require_attestation_evidence:
                raise VerificationError(
                    DenyReason.ATTESTATION_INVALID,
                    "attestation evidence is required",
                )

            hardware_quote = request.get("hardware_quote") if isinstance(request, Mapping) else None
            if hardware_quote is not None:
                if self.hardware_quote_store is None:
                    raise VerificationError(
                        DenyReason.ATTESTATION_INVALID,
                        "hardware quote is not trusted by this gate",
                    )
                measured_quote = verify.hardware_quote(
                    hardware_quote,
                    self.hardware_quote_store,
                    minimum=self.config.min_attestation,
                    now=now,
                    max_age=self.config.max_hardware_quote_age,
                    skew=self.config.skew,
                    definition_digest=definition.digest,
                    instance=instance.id,
                    nonce=proof_model.nonce,
                )
                claims["hardware_quote"] = measured_quote.vendor
            elif self.config.require_hardware_quote:
                raise VerificationError(
                    DenyReason.ATTESTATION_INVALID,
                    "hardware quote is required",
                )

            if grant.min_registry_version is not None and (
                snapshot.version < grant.min_registry_version
            ):
                raise VerificationError(
                    DenyReason.SNAPSHOT_TOO_OLD,
                    "snapshot predates the grant min_registry_version",
                )
            self._check_chain(grant, entities, snapshot.version, now)

            signed_grant = request.get("grant") if isinstance(request, Mapping) else None
            if signed_grant is None:
                if self.config.require_signed_grant:
                    raise VerificationError(
                        DenyReason.GRANT_INVALID,
                        "signed grant is required by this gate",
                    )
                signed_scope = grant.scope
            else:
                grant_payload = verify.grant(
                    signed_grant,
                    self.authority_store,
                    now=now,
                    skew=self.config.skew,
                )
                if grant_payload.id != grant.id or grant_payload.account != account.id:
                    raise VerificationError(
                        DenyReason.GRANT_INVALID,
                        "signed grant does not match the credential grant",
                    )
                signed_scope = grant_payload.scope
                if not scope_mod.subset(signed_scope, account.scope_ceiling):
                    raise VerificationError(
                        DenyReason.SCOPE_WIDEN_DENIED,
                        "signed grant exceeds the account ceiling",
                    )
                claims["signed_grant"] = grant_payload.id

            effective = scope_mod.effective(signed_scope, grant.scope, account.scope_ceiling)
            request_model = models.ProofRequest.model_validate(request)
            if not effective.covers(request_model.action, request_model.resource):
                raise VerificationError(
                    DenyReason.SCOPE_DENIED,
                    "effective scope does not cover the request",
                )

            claims.update(
                {
                    "principal": principal.id,
                    "account": account.id,
                    "definition": definition.id,
                    "instance": instance.id,
                    "grant": grant.id,
                    "attestation": credential_model.attestation.value,
                    "effective_scope": effective.to_dict(),
                    "registry_id": snapshot.registry_id,
                    "registry_version": snapshot.version,
                    "merkle_root": snapshot.merkle_root,
                }
            )

            require_object_state = bool(
                request.get("require_object_state", self.config.require_object_state)
            )
            if require_object_state:
                self._check_object_state(request, claims, now)

            context = {
                "request": dict(request),
                "claims": claims,
                "policy_context": dict(policy_context or {}),
            }
            policy_decision = self.policy.evaluate(context)
            if not policy_decision.allowed:
                raise VerificationError(
                    policy_decision.reason or DenyReason.POLICY_DENIED,
                    "policy denied the action",
                )
            if policy_decision.obligations:
                claims["policy"] = policy_decision.obligations

            return self._allow(
                now=now,
                request=request,
                claims=claims,
                credential_hash=credential_hash,
                account_id=account_id,
                registry_id=registry_id,
                registry_version=registry_version,
                merkle_root=merkle_root,
            )
        except AgentTrustError as exc:
            return self._deny(
                str(exc.reason),
                str(exc),
                now=now,
                request=request,
                claims=claims,
                credential_hash=credential_hash,
                account_id=account_id,
                registry_id=registry_id,
                registry_version=registry_version,
                merkle_root=merkle_root,
            )
        except Exception as exc:
            return self._deny(
                str(DenyReason.VERIFICATION_FAILED),
                f"gate failure: {exc}",
                now=now,
                request=request,
                claims=claims,
                credential_hash=credential_hash,
                account_id=account_id,
                registry_id=registry_id,
                registry_version=registry_version,
                merkle_root=merkle_root,
            )

    def verify_receipt(
        self,
        envelope: Mapping[str, Any],
        *,
        now: int,
        max_age: int | None = None,
    ) -> models.ReceiptPayload:
        return verify.receipt(
            envelope,
            self.trust_store,
            now=now,
            skew=self.config.skew,
            max_age=max_age,
        )

    # -- internals -----------------------------------------------------

    def _read_snapshot(self, now: int) -> models.Snapshot:
        if self._snapshot_cache is not None and self.config.snapshot_cache_ttl > 0:
            cached, received_at = self._snapshot_cache
            if now - received_at <= self.config.snapshot_cache_ttl and now < cached.expires_at:
                return cached

        envelope = self.registry.snapshot(None, now=now)
        payload = envelope.get("payload") if isinstance(envelope, Mapping) else None
        registry_id = payload.get("registry_id") if isinstance(payload, Mapping) else None
        if self.config.registry_id is not None and registry_id != self.config.registry_id:
            raise VerificationError(
                DenyReason.REGISTRY_MISMATCH,
                "snapshot is from another registry",
            )
        last_seen = (
            self.state_store.last_seen(registry_id)
            if self.state_store is not None and isinstance(registry_id, str)
            else self._last_seen
        )
        snapshot = verify.snapshot(
            envelope,
            self.registry_store,
            now=now,
            last_seen=last_seen,
            max_age=self.config.max_snapshot_age,
            max_ttl=self.config.max_snapshot_ttl,
        )
        seen = verify.SeenSnapshot.from_snapshot(snapshot)
        if self.state_store is not None:
            self.state_store.set_last_seen(seen)
        else:
            self._last_seen = seen
        self._snapshot_cache = (snapshot, now)
        return snapshot

    def _check_nonce(self, nonce: str, expires_at: int, now: int) -> None:
        self._nonces = {value: expiry for value, expiry in self._nonces.items() if expiry > now}
        if self.state_store is not None:
            if not self.state_store.consume_nonce(nonce, expires_at=expires_at, now=now):
                raise VerificationError(DenyReason.PROOF_REPLAY, "proof nonce was already accepted")
            return
        if nonce in self._nonces:
            raise VerificationError(DenyReason.PROOF_REPLAY, "proof nonce was already accepted")
        self._nonces[nonce] = expires_at

    def _check_chain(
        self,
        grant: models.GrantRecord,
        entities: Mapping[str, Any],
        registry_version: int,
        now: int,
    ) -> None:
        seen: set[str] = set()
        child = grant
        while child.parent_id is not None:
            if child.id in seen:
                raise VerificationError(
                    DenyReason.DELEGATION_INVALID, "delegation chain has a cycle"
                )
            seen.add(child.id)
            parent = entities.get(child.parent_id)
            if not isinstance(parent, models.GrantRecord):
                raise VerificationError(
                    DenyReason.ENTITY_NOT_FOUND, "parent grant is not in the snapshot"
                )
            _require_active(parent, now)
            if parent.min_registry_version is not None and (
                registry_version < parent.min_registry_version
            ):
                raise VerificationError(
                    DenyReason.SNAPSHOT_TOO_OLD,
                    "snapshot predates the parent min_registry_version",
                )
            try:
                verify.delegation(
                    _grant_payload(child),
                    _grant_payload(parent),
                    now=now,
                )
            except VerificationError:
                raise
            child = parent

    def _check_object_state(
        self,
        request: Mapping[str, Any],
        claims: dict[str, Any],
        now: int,
    ) -> None:
        if self.object_state is None or self.object_state_store is None:
            raise VerificationError(
                DenyReason.OBJECT_STATE_UNKNOWN,
                "object state is required but no connector is configured",
            )
        object_ref = request.get("object_ref")
        if not isinstance(object_ref, str) or not object_ref:
            raise VerificationError(DenyReason.OBJECT_STATE_UNKNOWN, "object_ref is missing")
        statement = self.object_state.check(object_ref, now=now)
        state = verify.object_state(
            statement,
            self.object_state_store,
            now=now,
            skew=self.config.skew,
        )
        if state.object != object_ref:
            raise VerificationError(
                DenyReason.OBJECT_STATE_UNKNOWN,
                "object-state statement names another object",
            )
        if state.state != "active":
            reason = {
                "suspended": DenyReason.OBJECT_STATE_SUSPENDED,
                "revoked": DenyReason.OBJECT_STATE_REVOKED,
                "unknown": DenyReason.OBJECT_STATE_UNKNOWN,
            }.get(state.state, DenyReason.OBJECT_STATE_UNKNOWN)
            raise VerificationError(reason, f"object state is {state.state!r}")
        claims["object_state"] = state.state

    def _allow(
        self,
        *,
        now: int,
        request: Mapping[str, Any],
        claims: dict[str, Any],
        credential_hash: str | None,
        account_id: str | None,
        registry_id: str | None,
        registry_version: int | None,
        merkle_root: str | None,
    ) -> Decision:
        try:
            receipt = self._emit_receipt(
                decision="allow",
                reason="allowed",
                now=now,
                request=request,
                claims=claims,
                credential_hash=credential_hash,
                account_id=account_id,
                registry_id=registry_id,
                registry_version=registry_version,
                merkle_root=merkle_root,
            )
        except ReceiptRequired as exc:
            return Decision(False, str(exc.reason), str(exc), None, claims)
        return Decision(True, "allowed", "allowed", receipt, claims)

    def _deny(
        self,
        reason: str,
        message: str,
        *,
        now: int,
        request: Mapping[str, Any],
        claims: dict[str, Any],
        credential_hash: str | None,
        account_id: str | None,
        registry_id: str | None,
        registry_version: int | None,
        merkle_root: str | None,
    ) -> Decision:
        try:
            receipt = self._emit_receipt(
                decision="deny",
                reason=reason,
                now=now,
                request=request,
                claims=claims,
                credential_hash=credential_hash,
                account_id=account_id,
                registry_id=registry_id,
                registry_version=registry_version,
                merkle_root=merkle_root,
            )
        except ReceiptRequired as exc:
            return Decision(False, str(exc.reason), str(exc), None, claims)
        return Decision(False, str(reason), message, receipt, claims)

    def _emit_receipt(
        self,
        *,
        decision: str,
        reason: str,
        now: int,
        request: Mapping[str, Any],
        claims: dict[str, Any],
        credential_hash: str | None,
        account_id: str | None,
        registry_id: str | None,
        registry_version: int | None,
        merkle_root: str | None,
    ) -> dict[str, Any] | None:
        if self.evidence is None:
            if self.config.require_receipts:
                raise ReceiptRequired("receipts are required but no sink is configured")
            return None

        action, resource, input_hash = _receipt_request_fields(request)
        payload = models.ReceiptPayload(
            id="receipt:" + uuid.uuid4().hex,
            decision=decision,
            reason=str(reason)[:128],
            credential_hash=credential_hash,
            account=account_id,
            action=action,
            resource=resource,
            input_hash=input_hash,
            registry_id=registry_id,
            registry_version=registry_version,
            merkle_root=merkle_root,
            at=now,
            gate=self.config.gate_id,
            claims=claims or {},
            ext={},
        )
        envelope = crypto.sign(
            payload.model_dump(mode="json"),
            models.RECEIPT_TYPE,
            self.key,
        )
        try:
            self.evidence.append(envelope, now=now)
        except Exception as exc:
            if self.config.require_receipts:
                raise ReceiptRequired(f"cannot append receipt: {exc}") from exc
            return None
        return envelope


def _entities(snapshot: models.Snapshot) -> dict[str, Any]:
    return {entry.id: models.parse_entity(entry.entity) for entry in snapshot.entities}


def _require_entity(
    entities: Mapping[str, Any],
    entity_id: str,
    model: type,
    label: str,
):
    entity = entities.get(entity_id)
    if entity is None:
        raise VerificationError(
            DenyReason.ENTITY_NOT_FOUND, f"{label} {entity_id!r} is not in the snapshot"
        )
    if not isinstance(entity, model):
        raise VerificationError(DenyReason.ENTITY_NOT_FOUND, f"{entity_id!r} is not a {label}")
    return entity


def _require_active(entity: Any, now: int) -> None:
    if isinstance(entity, models.Definition):
        if entity.status != "published":
            raise VerificationError(
                DenyReason.DEFINITION_NOT_PUBLISHED,
                f"definition {entity.id!r} is {entity.status!r}",
            )
        return
    if isinstance(entity, models.GrantRecord):
        if entity.status not in CLEAN_GRANT_STATUSES:
            raise VerificationError(
                DenyReason.ENTITY_NOT_ACTIVE,
                f"grant {entity.id!r} is {entity.status!r}",
            )
        if entity.exp <= now:
            raise VerificationError(
                DenyReason.ENTITY_NOT_ACTIVE, f"grant {entity.id!r} has expired"
            )
        return
    if isinstance(entity, models.Instance):
        if entity.status != "active":
            raise VerificationError(
                DenyReason.ENTITY_NOT_ACTIVE,
                f"instance {entity.id!r} is {entity.status!r}",
            )
        if entity.expires_at <= now:
            raise VerificationError(
                DenyReason.ENTITY_NOT_ACTIVE, f"instance {entity.id!r} has expired"
            )
        return
    if getattr(entity, "status", None) != "active":
        raise VerificationError(
            DenyReason.ENTITY_NOT_ACTIVE,
            f"{getattr(entity, 'kind', 'entity')} {entity.id!r} is not active",
        )


def _check_bindings(
    credential: models.CredentialPayload,
    account: models.Account,
    principal: models.Principal,
    definition: models.Definition,
    instance: models.Instance,
    grant: models.GrantRecord,
) -> None:
    if account.principal_id != principal.id:
        raise VerificationError(DenyReason.CREDENTIAL_INVALID, "account names another principal")
    if definition.account_id != account.id:
        raise VerificationError(
            DenyReason.DEFINITION_DIGEST_MISMATCH, "definition belongs to another account"
        )
    if instance.definition_id != definition.id:
        raise VerificationError(
            DenyReason.DEFINITION_DIGEST_MISMATCH, "instance belongs to another definition"
        )
    if instance.key != credential.key:
        raise VerificationError(
            DenyReason.CREDENTIAL_INVALID, "credential key is not the instance key"
        )
    if grant.account_id != account.id:
        raise VerificationError(DenyReason.GRANT_INVALID, "grant belongs to another account")
    if credential.sub.definition != definition.digest:
        raise VerificationError(
            DenyReason.DEFINITION_DIGEST_MISMATCH,
            "credential definition digest does not match the current revision",
        )
    if credential.grant != grant.id:
        raise VerificationError(DenyReason.GRANT_INVALID, "credential names another grant")


def _definition_id_for_digest(entities: Mapping[str, Any], digest: str) -> str:
    matches = [
        entity.id
        for entity in entities.values()
        if isinstance(entity, models.Definition) and entity.digest == digest
    ]
    if len(matches) != 1:
        raise VerificationError(
            DenyReason.DEFINITION_DIGEST_MISMATCH,
            "credential definition digest does not resolve to one definition",
        )
    return matches[0]


def _is_entity_id(value: str) -> bool:
    return isinstance(value, str) and ":" in value and not value.startswith("sha256:")


def _grant_payload(record: models.GrantRecord) -> models.GrantPayload:
    return models.GrantPayload(
        id=record.id,
        account=record.account_id,
        scope=record.scope,
        budget=record.budget,
        delegation_depth=record.delegation_depth,
        parent=record.parent_id,
        delegable_to=record.delegable_to,
        min_registry_version=record.min_registry_version,
        iat=record.iat,
        exp=record.exp,
        nonce="registry-record",
        ext={},
    )


def _receipt_request_fields(
    request: Mapping[str, Any],
) -> tuple[str, str, str | None]:
    try:
        value = models.ProofRequest.model_validate(request)
        return value.action, value.resource, value.input_hash
    except Exception:
        return "unknown", "unknown:unknown", None
