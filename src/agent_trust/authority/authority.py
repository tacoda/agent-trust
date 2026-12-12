"""Credential and grant issuance over a fresh signed registry snapshot."""

from __future__ import annotations

import secrets
import uuid
from collections.abc import Mapping, Sequence
from typing import Any

from agent_trust.authority.config import AuthorityConfig
from agent_trust.authority.errors import (
    AttestationInvalid,
    AttestationTooWeak,
    DefinitionMismatch,
    DefinitionNotPublished,
    DelegationError,
    EntityNotFound,
    InactiveEntity,
    InvalidRequest,
    RegistryUnavailable,
    ScopeDenied,
    SignerUnavailable,
)
from agent_trust.authority.registry import RegistryClient
from agent_trust.authority.signer import Signer
from agent_trust.core import crypto, models, verify
from agent_trust.core import scope as scope_mod

CLEAN_GRANT_STATUSES = {"active", "narrowed"}


class Authority:
    """Issue short-lived credentials and grants after checking the directory."""

    def __init__(
        self,
        signer: Signer,
        registry: RegistryClient,
        registry_trust_store: crypto.TrustStore,
        *,
        config: AuthorityConfig | None = None,
        registry_id: str | None = None,
        attestation_store: crypto.TrustStore | None = None,
        publisher_store: crypto.TrustStore | None = None,
    ) -> None:
        self.signer = signer
        self.registry = registry
        self.registry_trust_store = registry_trust_store
        self.attestation_store = attestation_store
        self.publisher_store = publisher_store
        self.config = config or AuthorityConfig()
        if not self.config.issuer_id.startswith("authority:"):
            raise InvalidRequest("issuer_id must start with 'authority:'")
        self.actor = self.config.issuer_id
        self.registry_id = registry_id
        self._last_seen: verify.SeenSnapshot | None = None

    @property
    def issuer_id(self) -> str:
        return self.config.issuer_id

    @property
    def public_key(self) -> str:
        return self.signer.public_key

    @property
    def kid(self) -> str:
        return self.signer.kid

    @property
    def trust_store(self) -> crypto.TrustStore:
        return crypto.TrustStore.from_public_key(self.signer.public_key)

    def __repr__(self) -> str:
        return f"Authority(issuer_id={self.issuer_id!r}, kid={self.kid!r})"

    # -- grants --------------------------------------------------------

    def issue_grant(
        self,
        account_id: str,
        scope: scope_mod.Scope | Mapping[str, Any],
        *,
        now: int,
        budget: Mapping[str, int] | None = None,
        delegation_depth: int = 1,
        parent_id: str | None = None,
        delegable_to: Sequence[str] = (),
        ttl: int | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        """Issue a signed grant and register its mutable record."""

        scope_value = scope_mod.parse_scope(scope)
        budget_value = dict(budget or {})
        delegable = list(delegable_to)
        if delegation_depth < 0:
            raise InvalidRequest("delegation_depth must be non-negative")
        if ttl is None:
            ttl = self.config.grant_ttl
        if ttl <= 0:
            raise InvalidRequest("grant ttl must be positive")
        ttl = min(ttl, self.config.max_grant_ttl)

        ids = [account_id]
        if parent_id is not None:
            ids.append(parent_id)
        snapshot = self._read_snapshot(ids, now=now)
        account = self._require(snapshot, account_id, models.Account, "account")
        self._require_active(account, now=now)
        if not scope_mod.subset(scope_value, account.scope_ceiling):
            raise ScopeDenied("requested scope exceeds the account ceiling")

        expires_at = now + ttl
        min_registry_version = snapshot.version
        if parent_id is not None:
            parent = self._require(snapshot, parent_id, models.GrantRecord, "grant")
            self._require_active(parent, now=now)
            if not scope_mod.subset(scope_value, parent.scope):
                raise ScopeDenied("child scope is not a subset of the parent scope")
            if not scope_mod.budget_subset(budget_value, parent.budget):
                raise DelegationError("child budget exceeds the parent budget")
            if account_id not in parent.delegable_to:
                raise DelegationError("account is not in the parent delegable_to list")
            if delegation_depth >= parent.delegation_depth:
                raise DelegationError("child grant does not consume delegation depth")
            if expires_at > parent.exp:
                raise DelegationError("child grant outlives its parent")
            if (
                parent.min_registry_version is not None
                and snapshot.version < parent.min_registry_version
            ):
                raise DelegationError("snapshot predates the parent min_registry_version")
            min_registry_version = max(parent.min_registry_version or 0, snapshot.version)

        payload = models.GrantPayload(
            id="grant:" + uuid.uuid4().hex,
            account=account_id,
            scope=scope_value,
            budget=budget_value,
            delegation_depth=delegation_depth,
            parent=parent_id,
            delegable_to=delegable,
            min_registry_version=min_registry_version,
            iat=now,
            exp=expires_at,
            nonce="nonce-" + secrets.token_urlsafe(16),
            ext={},
        )
        envelope = self._sign(payload.model_dump(mode="json"), models.GRANT_TYPE)

        record = {
            "kind": "grant",
            "id": payload.id,
            "account_id": payload.account,
            "scope": payload.scope.to_dict(),
            "budget": dict(payload.budget),
            "delegation_depth": payload.delegation_depth,
            "parent_id": payload.parent,
            "delegable_to": list(payload.delegable_to),
            "iat": payload.iat,
            "exp": payload.exp,
            "min_registry_version": payload.min_registry_version,
            "status": "active",
            "version": 0,
            "ext": {},
        }
        models.GrantRecord.model_validate(record)
        self.registry.register(
            record,
            actor=self.actor,
            now=now,
            idempotency_key=idempotency_key,
        )
        return envelope

    def delegate_grant(
        self,
        parent_id: str,
        account_id: str,
        scope: scope_mod.Scope | Mapping[str, Any],
        *,
        now: int,
        budget: Mapping[str, int] | None = None,
        delegation_depth: int = 0,
        delegable_to: Sequence[str] = (),
        ttl: int | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        return self.issue_grant(
            account_id,
            scope,
            now=now,
            budget=budget,
            delegation_depth=delegation_depth,
            parent_id=parent_id,
            delegable_to=delegable_to,
            ttl=ttl,
            idempotency_key=idempotency_key,
        )

    # -- credentials ---------------------------------------------------

    def issue_credential(
        self,
        *,
        account_id: str,
        definition_id: str,
        instance_id: str,
        grant_id: str,
        key: str,
        now: int,
        attestation: models.AttestationStrength | str | None = None,
        attestation_evidence: Mapping[str, Any] | None = None,
        ttl: int | None = None,
        nonce: str | None = None,
    ) -> dict[str, Any]:
        """Issue a short-lived credential bound to one instance and grant.

        Credential issuance reads a full snapshot so every binding comes from
        one registry version. Grant issuance uses a partial snapshot.
        """

        snapshot = self._read_snapshot(None, now=now)
        account = self._require(snapshot, account_id, models.Account, "account")
        principal = self._require(snapshot, account.principal_id, models.Principal, "principal")
        definition = self._require(snapshot, definition_id, models.Definition, "definition")
        instance = self._require(snapshot, instance_id, models.Instance, "instance")
        grant = self._require(snapshot, grant_id, models.GrantRecord, "grant")

        self._require_active(account, now=now)
        self._require_active(principal, now=now)
        self._require_active(definition, now=now)
        self._require_active(instance, now=now)
        self._require_active(grant, now=now)
        if self.config.require_publisher_signature:
            verify.definition_publisher(definition, self.publisher_store)

        if definition.account_id != account.id:
            raise DefinitionMismatch("definition belongs to another account")
        if instance.definition_id != definition.id:
            raise DefinitionMismatch("instance belongs to another definition")
        if instance.key != key:
            raise InvalidRequest("requested key does not match the registered instance")
        if grant.account_id != account.id:
            raise InvalidRequest("grant belongs to another account")
        if grant.min_registry_version is not None and snapshot.version < grant.min_registry_version:
            raise InvalidRequest("snapshot predates the grant min_registry_version")

        requested_strength = (
            models.AttestationStrength(attestation)
            if attestation is not None
            else instance.attestation
        )
        if requested_strength != instance.attestation:
            raise InvalidRequest(
                "credential strength must match the registered instance attestation"
            )
        if not models.attestation_meets(requested_strength, self.config.min_attestation):
            raise AttestationTooWeak(
                f"attestation {requested_strength.value!r} is below "
                f"{self.config.min_attestation.value!r}"
            )
        if attestation_evidence is None:
            if self.config.require_attestation_evidence:
                raise AttestationInvalid("attestation evidence is required")
        else:
            if self.attestation_store is None:
                raise AttestationInvalid("attestation evidence is not trusted by this authority")
            evidence = verify.attestation(
                attestation_evidence,
                self.attestation_store,
                minimum=self.config.min_attestation,
                now=now,
            )
            if evidence.definition_digest != definition.digest:
                raise AttestationInvalid("measured definition digest does not match the definition")
            if evidence.instance != instance.id:
                raise AttestationInvalid("attestation evidence names another instance")
            if evidence.strength != requested_strength:
                raise AttestationInvalid(
                    "attestation evidence strength differs from the credential"
                )

        if ttl is None:
            ttl = self.config.credential_ttl
        if ttl <= 0:
            raise InvalidRequest("credential ttl must be positive")
        ttl = min(ttl, instance.expires_at - now, grant.exp - now)
        if ttl <= 0:
            raise InactiveEntity("instance or grant has no remaining lifetime")

        registry_name = (
            snapshot.registry_id.split(":", 1)[1]
            if ":" in snapshot.registry_id
            else snapshot.registry_id
        )
        credential = models.CredentialPayload(
            iss=self.issuer_id,
            sub=models.CredentialSubject(
                principal=principal.id,
                account=account.id,
                definition=definition.digest,
                instance=instance.id,
            ),
            key=key,
            attestation=requested_strength,
            status=f"registry:{registry_name}/accounts/{account.handle}",
            grant=grant.id,
            iat=now,
            exp=now + ttl,
            nonce=nonce or "nonce-" + secrets.token_urlsafe(16),
            ext={},
        )
        return self._sign(credential.model_dump(mode="json"), models.CREDENTIAL_TYPE)

    # -- internals -----------------------------------------------------

    def _read_snapshot(
        self,
        ids: Sequence[str] | None,
        *,
        now: int,
        min_version: int | None = None,
    ) -> models.Snapshot:
        envelope = self.registry.snapshot(ids, now=now, min_version=min_version)
        snapshot = verify.snapshot(
            envelope,
            self.registry_trust_store,
            now=now,
            last_seen=self._last_seen,
            min_version=min_version,
            max_age=self.config.max_snapshot_age,
        )
        if self.registry_id is not None and snapshot.registry_id != self.registry_id:
            raise RegistryUnavailable(
                f"snapshot is from {snapshot.registry_id!r}, expected {self.registry_id!r}"
            )
        self._last_seen = verify.SeenSnapshot.from_snapshot(snapshot)
        return snapshot

    def _require(
        self,
        snapshot: models.Snapshot,
        entity_id: str,
        model: type,
        label: str,
    ):
        for entry in snapshot.entities:
            if entry.id == entity_id:
                entity = models.parse_entity(entry.entity)
                if not isinstance(entity, model):
                    raise InvalidRequest(f"{entity_id!r} is not a {label}")
                return entity
        raise EntityNotFound(f"{label} {entity_id!r} is not in the snapshot")

    def _require_active(self, entity: Any, *, now: int) -> None:
        if isinstance(entity, models.Definition):
            if entity.status != "published":
                raise DefinitionNotPublished(f"definition {entity.id!r} is {entity.status!r}")
            return
        if isinstance(entity, models.GrantRecord):
            if entity.status not in CLEAN_GRANT_STATUSES:
                raise InactiveEntity(f"grant {entity.id!r} is {entity.status!r}")
            if entity.exp <= now:
                raise InactiveEntity(f"grant {entity.id!r} has expired")
            return
        if isinstance(entity, models.Instance):
            if entity.status != "active":
                raise InactiveEntity(f"instance {entity.id!r} is {entity.status!r}")
            if entity.expires_at <= now:
                raise InactiveEntity(f"instance {entity.id!r} has expired")
            return
        if getattr(entity, "status", None) != "active":
            raise InactiveEntity(f"{getattr(entity, 'kind', 'entity')} {entity.id!r} is not active")

    def _sign(self, payload: Mapping[str, Any], payload_type: str) -> dict[str, Any]:
        try:
            return self.signer.sign(payload, payload_type)
        except Exception as exc:
            raise SignerUnavailable(f"signer failed: {exc}") from exc
