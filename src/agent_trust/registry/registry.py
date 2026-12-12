"""The registry as a library.

The registry signs versioned snapshots over an append-only event log. Every
write is one transaction: entity update, event append, and optional idempotency
record. The registry never signs a credential, never decides an action, and
never accepts an agent account as a writer.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from agent_trust.core import crypto, models, verify
from agent_trust.core import merkle as merkle_mod
from agent_trust.core import scope as scope_mod
from agent_trust.core.hashing import canonical_digest
from agent_trust.registry.errors import (
    ActorNotAllowed,
    Conflict,
    InvalidTransition,
    NotFound,
    RegistryError,
    ScopeWiden,
    SnapshotTooOld,
    VersionConflict,
)
from agent_trust.registry.store import Store

WRITER_PREFIXES = ("principal:", "operator:", "authority:", "service:")
AGENT_PREFIXES = ("account:", "agent:", "instance:", "run:")


class Registry:
    """A SQLite-backed authority directory with signed snapshots."""

    def __init__(
        self,
        store: Store,
        key: crypto.KeyPair | str,
        *,
        registry_id: str,
        snapshot_ttl: int = 60,
        max_snapshot_ttl: int = 300,
    ) -> None:
        if snapshot_ttl <= 0 or snapshot_ttl > max_snapshot_ttl:
            raise RegistryError(
                "snapshot_ttl must be positive and no greater than max_snapshot_ttl"
            )
        self.store = store
        self.key = key if isinstance(key, crypto.KeyPair) else crypto.keypair_from_private_text(key)
        self.registry_id = registry_id
        self.snapshot_ttl = snapshot_ttl
        self.max_snapshot_ttl = max_snapshot_ttl
        self.store.initialize(registry_id)

    def close(self) -> None:
        self.store.close()

    @property
    def public_key(self) -> str:
        return self.key.public_text

    @property
    def kid(self) -> str:
        return self.key.kid

    @property
    def trust_store(self) -> crypto.TrustStore:
        return crypto.TrustStore.from_public_key(self.key)

    @property
    def version(self) -> int:
        return self.store.version

    def __repr__(self) -> str:
        return f"Registry(registry_id={self.registry_id!r}, version={self.version})"

    # -- reads ---------------------------------------------------------

    def maybe_get(self, entity_id: str) -> dict[str, Any] | None:
        return self.store.entity(entity_id)

    def get(self, entity_id: str) -> dict[str, Any]:
        entity = self.store.entity(entity_id)
        if entity is None:
            raise NotFound(f"entity {entity_id!r} does not exist")
        return entity

    def list(self, kind: str | None = None) -> list[dict[str, Any]]:
        return self.store.entities(kind)

    def events(self, since: int = 0) -> list[dict[str, Any]]:
        return self.store.events(since)

    # -- writes --------------------------------------------------------

    def register(
        self,
        payload: Mapping[str, Any],
        *,
        actor: str,
        now: int,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        """Register a new entity. The caller's version field is replaced with 1."""

        self._check_actor(actor)
        request_hash = canonical_digest({"operation": "register", "payload": dict(payload)})
        cached = self._idempotent(idempotency_key, request_hash)
        if cached is not None:
            return cached

        entity = dict(payload)
        if "id" not in entity or "kind" not in entity:
            raise RegistryError("an entity needs id and kind")
        entity["version"] = 1
        models.parse_entity(entity)

        with self.store.transaction():
            if self.store.entity(entity["id"]) is not None:
                raise Conflict(f"entity {entity['id']!r} already exists")
            self.store.put_entity(entity, now=now)
            self.store.append_event(
                entity=entity["id"],
                operation="register",
                before_hash=None,
                after_hash=models.entity_hash(entity),
                actor=actor,
                at=now,
            )
            if idempotency_key is not None:
                self.store.idempotency_store(idempotency_key, request_hash, entity, now=now)
        return entity

    def transfer(
        self,
        account_id: str,
        new_principal_id: str,
        *,
        actor: str,
        now: int,
        expected_version: int | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        """Move an account to another principal and revoke its active grants."""

        self._check_actor(actor)
        request = {"entity": account_id, "new_principal_id": new_principal_id}
        request_hash = canonical_digest({"operation": "transfer", **request})
        cached = self._idempotent(idempotency_key, request_hash)
        if cached is not None:
            return cached

        principal = self.get(new_principal_id)
        if principal["kind"] != "principal" or principal["status"] != "active":
            raise RegistryError("new principal must be an active principal")

        with self.store.transaction():
            account = self.store.entity(account_id)
            if account is None:
                raise NotFound(f"entity {account_id!r} does not exist")
            if account["kind"] != "account":
                raise RegistryError("transfer only applies to accounts")
            if expected_version is not None and account["version"] != expected_version:
                raise VersionConflict("account version does not match expected_version")

            for grant in self.store.entities(kind="grant"):
                if grant["account_id"] != account_id or grant["status"] not in (
                    "active",
                    "narrowed",
                ):
                    continue
                before = models.entity_hash(grant)
                grant["status"] = "revoked"
                grant["version"] = int(grant["version"]) + 1
                models.parse_entity(grant)
                self.store.put_entity(grant, now=now)
                self.store.append_event(
                    entity=grant["id"],
                    operation="revoke",
                    before_hash=before,
                    after_hash=models.entity_hash(grant),
                    actor=actor,
                    at=now,
                )

            before = models.entity_hash(account)
            account["principal_id"] = new_principal_id
            account["version"] = int(account["version"]) + 1
            models.parse_entity(account)
            self.store.put_entity(account, now=now)
            self.store.append_event(
                entity=account_id,
                operation="transfer",
                before_hash=before,
                after_hash=models.entity_hash(account),
                actor=actor,
                at=now,
            )
            if idempotency_key is not None:
                self.store.idempotency_store(idempotency_key, request_hash, account, now=now)
        return account

    def narrow(
        self,
        grant_id: str,
        new_scope: scope_mod.Scope | Mapping[str, Any],
        *,
        actor: str,
        now: int,
        expected_version: int | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        """Narrow a grant scope. A widening request is refused."""

        scope_value = scope_mod.parse_scope(new_scope)

        def mutate(current: dict[str, Any]) -> dict[str, Any]:
            if current["kind"] != "grant":
                raise RegistryError("narrow only applies to grants")
            if current["status"] not in ("active", "narrowed"):
                raise InvalidTransition("only an active or narrowed grant can be narrowed")
            current_scope = scope_mod.Scope.from_dict(current["scope"])
            if not scope_mod.subset(scope_value, current_scope):
                raise ScopeWiden("new scope is not a subset of the current scope")
            current["scope"] = scope_value.to_dict()
            current["status"] = "narrowed"
            return current

        return self._update(
            grant_id,
            "narrow",
            {"scope": scope_value.to_dict()},
            mutate,
            actor=actor,
            now=now,
            expected_version=expected_version,
            idempotency_key=idempotency_key,
        )

    def suspend(
        self,
        entity_id: str,
        *,
        actor: str,
        now: int,
        expected_version: int | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        return self._transition(
            entity_id,
            "suspended",
            actor=actor,
            now=now,
            expected_version=expected_version,
            idempotency_key=idempotency_key,
        )

    def revoke(
        self,
        entity_id: str,
        *,
        actor: str,
        now: int,
        expected_version: int | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        return self._transition(
            entity_id,
            "revoked",
            actor=actor,
            now=now,
            expected_version=expected_version,
            idempotency_key=idempotency_key,
        )

    def retire(
        self,
        entity_id: str,
        *,
        actor: str,
        now: int,
        expected_version: int | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        return self._transition(
            entity_id,
            "retired",
            actor=actor,
            now=now,
            expected_version=expected_version,
            idempotency_key=idempotency_key,
        )

    def deprecate(
        self,
        definition_id: str,
        *,
        actor: str,
        now: int,
        expected_version: int | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        return self._transition(
            definition_id,
            "deprecated",
            actor=actor,
            now=now,
            expected_version=expected_version,
            idempotency_key=idempotency_key,
        )

    # -- snapshots -----------------------------------------------------

    def snapshot(
        self,
        ids: Sequence[str] | None = None,
        *,
        now: int,
        min_version: int | None = None,
    ) -> dict[str, Any]:
        """Sign a full or partial snapshot."""

        if self.snapshot_ttl <= 0 or self.snapshot_ttl > self.max_snapshot_ttl:
            raise RegistryError("invalid snapshot TTL")

        with self.store.transaction():
            current_version = self.store.version
            if min_version is not None and current_version < min_version:
                raise SnapshotTooOld(
                    f"registry version {current_version} is below min_version {min_version}"
                )

            all_entities = self.store.entities()
            all_by_id = {entity["id"]: entity for entity in all_entities}
            if ids is None:
                selected = all_entities
            else:
                missing = sorted(set(ids) - set(all_by_id))
                if missing:
                    raise NotFound(f"entities not found: {', '.join(missing)}")
                selected = [all_by_id[entity_id] for entity_id in sorted(set(ids))]

            leaves = merkle_mod.leaves_for(
                [(entity["id"], models.entity_hash(entity)) for entity in all_entities]
            )
            root = merkle_mod.merkle_root(leaves)
            index_by_id = {entity["id"]: index for index, entity in enumerate(all_entities)}
            partial = ids is not None and len(selected) < len(all_entities)

            entries: list[dict[str, Any]] = []
            for entity in sorted(selected, key=lambda value: value["id"]):
                digest = models.entity_hash(entity)
                entry: dict[str, Any] = {
                    "id": entity["id"],
                    "entity": entity,
                    "hash": digest,
                }
                if partial:
                    proof = merkle_mod.merkle_proof(leaves, index_by_id[entity["id"]])
                    entry["proof"] = [{"side": step.side, "hash": step.hash} for step in proof]
                entries.append(entry)

            last_event = self.store.last_event()
            event_seq = int(last_event["seq"]) if last_event is not None else 0
            event_hash = (
                str(last_event["hash"]) if last_event is not None else merkle_mod.EMPTY_ROOT
            )
            prev_version = int(self.store.meta("last_snapshot_version") or "0")
            prev_root = self.store.meta("last_snapshot_root") or merkle_mod.EMPTY_ROOT

            payload = {
                "type": models.SNAPSHOT_TYPE,
                "registry_id": self.registry_id,
                "version": current_version,
                "prev_version": prev_version,
                "prev_root": prev_root,
                "issued_at": now,
                "expires_at": now + self.snapshot_ttl,
                "entity_count": len(all_entities),
                "entities": entries,
                "merkle_root": root,
                "event_seq": event_seq,
                "event_hash": event_hash,
            }
            models.Snapshot.model_validate(payload)
            envelope = crypto.sign(payload, models.SNAPSHOT_TYPE, self.key)
            self.store.set_meta("last_snapshot_version", str(current_version))
            self.store.set_meta("last_snapshot_root", root)
            return envelope

    def read_snapshot(
        self,
        ids: Sequence[str] | None = None,
        *,
        now: int,
        min_version: int | None = None,
    ) -> tuple[dict[str, Any], models.Snapshot]:
        envelope = self.snapshot(ids, now=now, min_version=min_version)
        snapshot = verify.snapshot(
            envelope,
            self.trust_store,
            now=now,
            min_version=min_version,
        )
        return envelope, snapshot

    # -- internals -----------------------------------------------------

    def _check_actor(self, actor: str) -> None:
        if not isinstance(actor, str) or not actor:
            raise ActorNotAllowed("an actor is required")
        if actor.startswith(AGENT_PREFIXES):
            raise ActorNotAllowed("agent accounts cannot write to the registry")
        if not actor.startswith(WRITER_PREFIXES):
            raise ActorNotAllowed(
                "writer must be a principal, operator, authority, or service actor"
            )

    def _idempotent(self, key: str | None, request_hash: str) -> dict[str, Any] | None:
        if key is None:
            return None
        return self.store.idempotency_lookup(key, request_hash)

    def _update(
        self,
        entity_id: str,
        operation: str,
        request: Mapping[str, Any],
        mutate: Any,
        *,
        actor: str,
        now: int,
        expected_version: int | None,
        idempotency_key: str | None,
    ) -> dict[str, Any]:
        self._check_actor(actor)
        request_hash = canonical_digest(
            {"operation": operation, "entity": entity_id, "request": dict(request)}
        )
        cached = self._idempotent(idempotency_key, request_hash)
        if cached is not None:
            return cached

        with self.store.transaction():
            current = self.store.entity(entity_id)
            if current is None:
                raise NotFound(f"entity {entity_id!r} does not exist")
            if expected_version is not None and current["version"] != expected_version:
                raise VersionConflict("entity version does not match expected_version")
            before = models.entity_hash(current)
            updated = mutate(dict(current))
            updated["version"] = int(current["version"]) + 1
            models.parse_entity(updated)
            self.store.put_entity(updated, now=now)
            self.store.append_event(
                entity=entity_id,
                operation=operation,
                before_hash=before,
                after_hash=models.entity_hash(updated),
                actor=actor,
                at=now,
            )
            if idempotency_key is not None:
                self.store.idempotency_store(idempotency_key, request_hash, updated, now=now)
        return updated

    def _transition(
        self,
        entity_id: str,
        new_status: str,
        *,
        actor: str,
        now: int,
        expected_version: int | None,
        idempotency_key: str | None,
    ) -> dict[str, Any]:
        def mutate(current: dict[str, Any]) -> dict[str, Any]:
            kind = current["kind"]
            allowed = self._allowed_transition(kind, current["status"], new_status)
            if not allowed:
                raise InvalidTransition(
                    f"cannot move {kind} from {current['status']!r} to {new_status!r}"
                )
            current["status"] = new_status
            return current

        return self._update(
            entity_id,
            new_status,
            {},
            mutate,
            actor=actor,
            now=now,
            expected_version=expected_version,
            idempotency_key=idempotency_key,
        )

    @staticmethod
    def _allowed_transition(kind: str, current: str, new_status: str) -> bool:
        if new_status == "deprecated":
            return kind == "definition" and current == "published"
        if new_status == "suspended":
            return kind in {"principal", "account", "grant"} and current in {
                "active",
                "narrowed",
            }
        if new_status == "revoked":
            return kind in {"principal", "account", "instance", "grant"} and current in {
                "active",
                "narrowed",
                "suspended",
            }
        if new_status == "retired":
            return kind in {"principal", "account", "definition"} and current != "retired"
        return False
