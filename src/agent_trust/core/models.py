"""Strict data models for the Agent Trust profile.

Every payload that can be signed has a model with ``extra="forbid"``. Additive
fields travel in ``ext``. Models are frozen after validation.

The models are the Python reference form of the JSON Schemas in ``spec/schemas``.
The schemas remain normative; a model that disagrees with a schema is a defect.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from enum import StrEnum
from typing import Annotated, Any, Literal, TypeAlias

from pydantic import (
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    PlainSerializer,
    TypeAdapter,
    field_validator,
    model_serializer,
    model_validator,
)

from agent_trust.core import crypto, hashing
from agent_trust.core import scope as scope_mod
from agent_trust.core.errors import ModelError

SNAPSHOT_TYPE = "agent-trust.registry.snapshot.v1"
CREDENTIAL_TYPE = "agent-trust.credential.v1"
GRANT_TYPE = "agent-trust.grant.v1"
PROOF_TYPE = "agent-trust.proof.v1"
RECEIPT_TYPE = "agent-trust.receipt.v1"
OBJECT_STATE_TYPE = "agent-trust.object_state.v1"
ATTESTATION_TYPE = "agent-trust.attestation.v1"
DEFINITION_PUBLISHER_TYPE = "agent-trust.definition-publisher.v1"
EVIDENCE_CHECKPOINT_TYPE = "agent-trust.evidence.checkpoint.v1"
HARDWARE_QUOTE_TYPE = "agent-trust.hardware-quote.v1"
TRUST_ANCHOR_SET_TYPE = "agent-trust.trust-anchor-set.v1"

ENTITY_ID_RE = re.compile(r"^[a-z][a-z0-9+.-]*:[^\s]+$")
HANDLE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*@[A-Za-z0-9][A-Za-z0-9._-]*$")
MAX_ID_LENGTH = 512


class AgentTrustModel(BaseModel):
    """Base model: strict types, no unknown fields, immutable after validation."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class AttestationStrength(StrEnum):
    """How well the issuer could attest what it certified."""

    SELF = "self"
    LAUNCHER = "launcher"
    PLATFORM = "platform"
    HARDWARE = "hardware"

    @property
    def rank(self) -> int:
        return _ATTESTATION_RANK[self]


_ATTESTATION_RANK = {
    AttestationStrength.SELF: 0,
    AttestationStrength.LAUNCHER: 1,
    AttestationStrength.PLATFORM: 2,
    AttestationStrength.HARDWARE: 3,
}


def attestation_meets(value: AttestationStrength, minimum: AttestationStrength) -> bool:
    return value.rank >= minimum.rank


def _coerce_attestation(value: Any) -> AttestationStrength:
    if isinstance(value, AttestationStrength):
        return value
    if isinstance(value, str):
        try:
            return AttestationStrength(value)
        except ValueError as exc:
            raise ValueError(f"unknown attestation strength: {value!r}") from exc
    raise ValueError("attestation strength must be a string")


AttestationField = Annotated[AttestationStrength, BeforeValidator(_coerce_attestation)]


EntityStatus: TypeAlias = Literal["active", "suspended", "revoked", "retired"]
DefinitionStatus: TypeAlias = Literal["published", "deprecated", "retired"]
InstanceStatus: TypeAlias = Literal["active", "expired", "revoked"]
GrantStatus: TypeAlias = Literal["active", "narrowed", "suspended", "revoked", "expired"]
ObjectState: TypeAlias = Literal["active", "suspended", "revoked", "unknown"]
Decision: TypeAlias = Literal["allow", "deny"]


def _coerce_scope(value: Any) -> scope_mod.Scope:
    if isinstance(value, scope_mod.Scope):
        return value
    if isinstance(value, Mapping):
        return scope_mod.Scope.from_dict(value)
    if isinstance(value, (list, tuple)):
        return scope_mod.Scope(capabilities=tuple(value))
    raise ValueError("scope must be a scope object or a capability list")


def _serialize_scope(value: scope_mod.Scope) -> dict[str, Any]:
    return value.to_dict()


ScopeField = Annotated[
    scope_mod.Scope,
    BeforeValidator(_coerce_scope),
    PlainSerializer(_serialize_scope, return_type=dict),
]


def _validate_entity_id(value: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) > MAX_ID_LENGTH
        or not ENTITY_ID_RE.fullmatch(value)
    ):
        raise ValueError("expected an entity id of the form scheme:rest")
    return value


def _validate_digest(value: str) -> str:
    if not hashing.is_digest(value):
        raise ValueError("expected sha256:<64 lowercase hex characters>")
    return value


def _validate_public_key(value: str) -> str:
    try:
        crypto.decode_public_key(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"invalid public key: {exc}") from exc
    return value


def _validate_optional_public_key(value: str | None) -> str | None:
    return None if value is None else _validate_public_key(value)


def _validate_optional_signature(value: str | None) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", value):
        raise ValueError("publisher signature must be unpadded base64url")
    return value


def _validate_action(value: str) -> str:
    scope_mod.validate_action(value, allow_wildcard=False)
    return value


def _validate_resource(value: str) -> str:
    scope_mod.parse_resource(value, allow_wildcards=False)
    return value


def _validate_handle(value: str) -> str:
    if not HANDLE_RE.fullmatch(value):
        raise ValueError("handle must be name@harness")
    return value


def _validate_budget(value: dict[str, int]) -> dict[str, int]:
    for name, amount in value.items():
        if not re.fullmatch(r"^[a-z][a-z0-9_-]*$", name):
            raise ValueError(f"invalid budget name: {name!r}")
        if not isinstance(amount, int) or isinstance(amount, bool):
            raise ValueError(f"budget {name!r} must be an integer")
        if amount < 0 or amount > 2**53 - 1:
            raise ValueError(f"budget {name!r} is outside the safe range")
    return value


def _validate_entity_list(value: list[str]) -> list[str]:
    for item in value:
        _validate_entity_id(item)
    if len(set(value)) != len(value):
        raise ValueError("entity ids must be unique")
    return value


class Principal(AgentTrustModel):
    kind: Literal["principal"] = "principal"
    id: str
    org: str = Field(min_length=1, max_length=256)
    status: EntityStatus = "active"
    version: int = Field(ge=0)
    ext: dict[str, Any] = Field(default_factory=dict)

    _id = field_validator("id")(_validate_entity_id)


class Account(AgentTrustModel):
    kind: Literal["account"] = "account"
    id: str
    principal_id: str
    handle: str
    scope_ceiling: ScopeField
    status: EntityStatus = "active"
    version: int = Field(ge=0)
    ext: dict[str, Any] = Field(default_factory=dict)

    _id = field_validator("id")(_validate_entity_id)
    _principal = field_validator("principal_id")(_validate_entity_id)
    _handle = field_validator("handle")(_validate_handle)


class Definition(AgentTrustModel):
    kind: Literal["definition"] = "definition"
    id: str
    account_id: str
    name: str = Field(min_length=1, max_length=256)
    harness: str = Field(min_length=1, max_length=128)
    revision: int = Field(ge=1)
    digest: str
    status: DefinitionStatus = "published"
    version: int = Field(ge=0)
    publisher_key: str | None = None
    publisher_signature: str | None = None
    ext: dict[str, Any] = Field(default_factory=dict)

    _id = field_validator("id")(_validate_entity_id)
    _account = field_validator("account_id")(_validate_entity_id)
    _digest = field_validator("digest")(_validate_digest)
    _publisher_key = field_validator("publisher_key")(_validate_optional_public_key)
    _publisher_signature = field_validator("publisher_signature")(_validate_optional_signature)

    @model_serializer(mode="wrap")
    def _drop_empty_publisher(self, handler: Any) -> dict[str, Any]:
        data = handler(self)
        if data.get("publisher_key") is None:
            data.pop("publisher_key", None)
        if data.get("publisher_signature") is None:
            data.pop("publisher_signature", None)
        return data


class DefinitionPublisherPayload(AgentTrustModel):
    type: Literal["agent-trust.definition-publisher.v1"] = DEFINITION_PUBLISHER_TYPE
    definition: str
    digest: str

    _definition = field_validator("definition")(_validate_entity_id)
    _digest = field_validator("digest")(_validate_digest)


class HardwareQuotePayload(AgentTrustModel):
    type: Literal["agent-trust.hardware-quote.v1"] = HARDWARE_QUOTE_TYPE
    definition_digest: str
    environment_digest: str | None = None
    instance: str
    nonce: str = Field(min_length=8, max_length=256)
    measured_at: int = Field(ge=0)
    strength: AttestationField
    vendor: str = Field(min_length=1, max_length=128)
    quote: str | None = None
    quote_format: str | None = Field(default=None, max_length=64)
    ext: dict[str, Any] = Field(default_factory=dict)

    _definition = field_validator("definition_digest")(_validate_digest)
    _instance = field_validator("instance")(_validate_entity_id)

    @field_validator("environment_digest")
    @classmethod
    def _environment(cls, value: str | None) -> str | None:
        return None if value is None else _validate_digest(value)

    @field_validator("quote")
    @classmethod
    def _quote(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", value):
            raise ValueError("quote must be unpadded base64url")
        return value


class CheckpointPayload(AgentTrustModel):
    type: Literal["agent-trust.evidence.checkpoint.v1"] = EVIDENCE_CHECKPOINT_TYPE
    gate: str
    seq: int = Field(ge=0)
    hash: str | None = None
    at: int = Field(ge=0)

    _gate = field_validator("gate")(_validate_entity_id)

    @field_validator("hash")
    @classmethod
    def _hash(cls, value: str | None) -> str | None:
        return None if value is None else _validate_digest(value)

    @model_validator(mode="after")
    def _check_shape(self) -> CheckpointPayload:
        if self.seq == 0 and self.hash is not None:
            raise ValueError("checkpoint seq 0 must have no hash")
        if self.seq > 0 and self.hash is None:
            raise ValueError("checkpoint seq greater than 0 needs a hash")
        return self


class AnchorEntry(AgentTrustModel):
    kid: str
    public_key: str
    not_before: int = Field(default=0, ge=0)
    not_after: int | None = Field(default=None, ge=0)
    successor: str | None = Field(default=None, max_length=128)
    revoked: bool = False

    _public_key = field_validator("public_key")(_validate_public_key)

    @model_validator(mode="after")
    def _check_anchor(self) -> AnchorEntry:
        if self.not_after is not None and self.not_after <= self.not_before:
            raise ValueError("not_after must be later than not_before")
        if self.kid != crypto.decode_public_key(self.public_key).kid:
            raise ValueError("anchor kid does not match its public key")
        return self


class TrustAnchorSetPayload(AgentTrustModel):
    type: Literal["agent-trust.trust-anchor-set.v1"] = TRUST_ANCHOR_SET_TYPE
    issuer: str
    issued_at: int = Field(ge=0)
    anchors: list[AnchorEntry]
    ext: dict[str, Any] = Field(default_factory=dict)

    _issuer = field_validator("issuer")(_validate_entity_id)

    @model_validator(mode="after")
    def _check_anchors(self) -> TrustAnchorSetPayload:
        if not self.anchors:
            raise ValueError("anchor set must contain at least one anchor")
        kids = [anchor.kid for anchor in self.anchors]
        if len(set(kids)) != len(kids):
            raise ValueError("anchor kids must be unique")
        return self


class Instance(AgentTrustModel):
    kind: Literal["instance"] = "instance"
    id: str
    definition_id: str
    key: str
    launched_at: int = Field(ge=0)
    expires_at: int = Field(ge=0)
    attestation: AttestationField
    status: InstanceStatus = "active"
    version: int = Field(ge=0)
    ext: dict[str, Any] = Field(default_factory=dict)

    _id = field_validator("id")(_validate_entity_id)
    _definition = field_validator("definition_id")(_validate_entity_id)
    _key = field_validator("key")(_validate_public_key)

    @model_validator(mode="after")
    def _check_lifetime(self) -> Instance:
        if self.expires_at <= self.launched_at:
            raise ValueError("expires_at must be later than launched_at")
        return self


class GrantRecord(AgentTrustModel):
    kind: Literal["grant"] = "grant"
    id: str
    account_id: str
    scope: ScopeField
    budget: dict[str, int] = Field(default_factory=dict)
    delegation_depth: int = Field(ge=0)
    parent_id: str | None = None
    delegable_to: list[str] = Field(default_factory=list)
    iat: int = Field(ge=0)
    exp: int = Field(ge=0)
    min_registry_version: int | None = Field(default=None, ge=0)
    status: GrantStatus = "active"
    version: int = Field(ge=0)
    ext: dict[str, Any] = Field(default_factory=dict)

    _id = field_validator("id")(_validate_entity_id)
    _account = field_validator("account_id")(_validate_entity_id)
    _budget = field_validator("budget")(_validate_budget)
    _delegable = field_validator("delegable_to")(_validate_entity_list)

    @field_validator("parent_id")
    @classmethod
    def _parent_id(cls, value: str | None) -> str | None:
        return None if value is None else _validate_entity_id(value)

    @model_validator(mode="after")
    def _check_lifetime(self) -> GrantRecord:
        if self.exp <= self.iat:
            raise ValueError("exp must be later than iat")
        return self


class Event(AgentTrustModel):
    kind: Literal["event"] = "event"
    seq: int = Field(ge=1)
    entity: str
    operation: str = Field(min_length=1, max_length=64)
    before_hash: str | None = None
    after_hash: str | None = None
    actor: str
    at: int = Field(ge=0)
    prev_hash: str | None = None
    hash: str

    _entity = field_validator("entity")(_validate_entity_id)
    _actor = field_validator("actor")(_validate_entity_id)
    _hash = field_validator("hash")(_validate_digest)

    @field_validator("before_hash", "after_hash", "prev_hash")
    @classmethod
    def _optional_digest(cls, value: str | None) -> str | None:
        return None if value is None else _validate_digest(value)


Entity: TypeAlias = Principal | Account | Definition | Instance | GrantRecord
_ENTITY_ADAPTER: TypeAdapter[Entity] = TypeAdapter(
    Annotated[
        Principal | Account | Definition | Instance | GrantRecord,
        Field(discriminator="kind"),
    ]
)


def parse_entity(value: Mapping[str, Any] | BaseModel) -> Entity:
    """Parse a directory entity from its discriminated JSON form."""

    payload = to_payload(value)
    try:
        return _ENTITY_ADAPTER.validate_python(payload)
    except Exception as exc:
        raise ModelError(f"invalid entity: {exc}") from exc


class CredentialSubject(AgentTrustModel):
    principal: str
    account: str
    definition: str
    instance: str

    _principal = field_validator("principal")(_validate_entity_id)
    _account = field_validator("account")(_validate_entity_id)
    _definition = field_validator("definition")(_validate_digest)
    _instance = field_validator("instance")(_validate_entity_id)


class CredentialPayload(AgentTrustModel):
    type: Literal["agent-trust.credential.v1"] = CREDENTIAL_TYPE
    iss: str
    sub: CredentialSubject
    key: str
    attestation: AttestationField
    status: str
    grant: str | None = None
    iat: int = Field(ge=0)
    exp: int = Field(ge=0)
    nonce: str = Field(min_length=8, max_length=256)
    ext: dict[str, Any] = Field(default_factory=dict)

    _iss = field_validator("iss")(_validate_entity_id)
    _key = field_validator("key")(_validate_public_key)
    _status = field_validator("status")(_validate_entity_id)

    @field_validator("grant")
    @classmethod
    def _grant(cls, value: str | None) -> str | None:
        return None if value is None else _validate_entity_id(value)

    @model_validator(mode="after")
    def _check_lifetime(self) -> CredentialPayload:
        if self.exp <= self.iat:
            raise ValueError("exp must be later than iat")
        return self


class GrantPayload(AgentTrustModel):
    type: Literal["agent-trust.grant.v1"] = GRANT_TYPE
    id: str
    account: str
    scope: ScopeField
    budget: dict[str, int] = Field(default_factory=dict)
    delegation_depth: int = Field(ge=0)
    parent: str | None = None
    delegable_to: list[str] = Field(default_factory=list)
    min_registry_version: int | None = Field(default=None, ge=0)
    iat: int = Field(ge=0)
    exp: int = Field(ge=0)
    nonce: str = Field(min_length=8, max_length=256)
    ext: dict[str, Any] = Field(default_factory=dict)

    _id = field_validator("id")(_validate_entity_id)
    _account = field_validator("account")(_validate_entity_id)
    _budget = field_validator("budget")(_validate_budget)
    _delegable = field_validator("delegable_to")(_validate_entity_list)

    @field_validator("parent")
    @classmethod
    def _parent(cls, value: str | None) -> str | None:
        return None if value is None else _validate_entity_id(value)

    @model_validator(mode="after")
    def _check_lifetime(self) -> GrantPayload:
        if self.exp <= self.iat:
            raise ValueError("exp must be later than iat")
        return self


class MerkleStepModel(AgentTrustModel):
    side: Literal["left", "right"]
    hash: str

    _hash = field_validator("hash")(_validate_digest)


class SnapshotEntity(AgentTrustModel):
    id: str
    entity: dict[str, Any]
    hash: str
    proof: list[MerkleStepModel] | None = None

    _id = field_validator("id")(_validate_entity_id)
    _hash = field_validator("hash")(_validate_digest)

    @model_validator(mode="after")
    def _check_entity_id(self) -> SnapshotEntity:
        embedded = self.entity.get("id")
        if embedded is not None and embedded != self.id:
            raise ValueError("snapshot entry id does not match the embedded entity id")
        return self


class Snapshot(AgentTrustModel):
    type: Literal["agent-trust.registry.snapshot.v1"] = SNAPSHOT_TYPE
    registry_id: str
    version: int = Field(ge=0)
    prev_version: int | None = Field(default=None, ge=0)
    prev_root: str | None = None
    issued_at: int = Field(ge=0)
    expires_at: int = Field(ge=0)
    entity_count: int = Field(ge=0)
    entities: list[SnapshotEntity]
    merkle_root: str
    event_seq: int = Field(ge=0)
    event_hash: str

    _registry = field_validator("registry_id")(_validate_entity_id)
    _root = field_validator("merkle_root")(_validate_digest)
    _event_hash = field_validator("event_hash")(_validate_digest)

    @field_validator("prev_root")
    @classmethod
    def _prev_root(cls, value: str | None) -> str | None:
        return None if value is None else _validate_digest(value)

    @model_validator(mode="after")
    def _check_shape(self) -> Snapshot:
        if self.expires_at <= self.issued_at:
            raise ValueError("expires_at must be later than issued_at")
        if (self.prev_version is None) != (self.prev_root is None):
            raise ValueError("prev_version and prev_root must both be present or both be absent")
        ids = [entry.id for entry in self.entities]
        if ids != sorted(ids):
            raise ValueError("snapshot entities must be sorted by id")
        if len(set(ids)) != len(ids):
            raise ValueError("snapshot entities must have unique ids")
        if len(self.entities) > self.entity_count:
            raise ValueError("snapshot contains more entities than entity_count")
        return self


class ProofRequest(AgentTrustModel):
    model_config = ConfigDict(extra="ignore", frozen=True, strict=True)

    action: str
    resource: str
    input_hash: str

    _action = field_validator("action")(_validate_action)
    _resource = field_validator("resource")(_validate_resource)
    _input_hash = field_validator("input_hash")(_validate_digest)


class ProofPayload(AgentTrustModel):
    type: Literal["agent-trust.proof.v1"] = PROOF_TYPE
    credential_hash: str
    action: str
    resource: str
    input_hash: str
    nonce: str = Field(min_length=8, max_length=256)
    iat: int = Field(ge=0)
    exp: int = Field(ge=0)
    ext: dict[str, Any] = Field(default_factory=dict)

    _credential_hash = field_validator("credential_hash")(_validate_digest)
    _action = field_validator("action")(_validate_action)
    _resource = field_validator("resource")(_validate_resource)
    _input_hash = field_validator("input_hash")(_validate_digest)

    @model_validator(mode="after")
    def _check_lifetime(self) -> ProofPayload:
        if self.exp <= self.iat:
            raise ValueError("exp must be later than iat")
        return self


class ReceiptPayload(AgentTrustModel):
    type: Literal["agent-trust.receipt.v1"] = RECEIPT_TYPE
    id: str
    decision: Decision
    reason: str = Field(min_length=1, max_length=128)
    credential_hash: str | None = None
    account: str | None = None
    action: str
    resource: str
    input_hash: str | None = None
    registry_id: str | None = None
    registry_version: int | None = Field(default=None, ge=0)
    merkle_root: str | None = None
    at: int = Field(ge=0)
    gate: str
    claims: dict[str, Any] | None = None
    ext: dict[str, Any] = Field(default_factory=dict)

    _id = field_validator("id")(_validate_entity_id)
    _action = field_validator("action")(_validate_action)
    _resource = field_validator("resource")(_validate_resource)
    _gate = field_validator("gate")(_validate_entity_id)

    @field_validator("credential_hash", "input_hash", "merkle_root")
    @classmethod
    def _optional_digest(cls, value: str | None) -> str | None:
        return None if value is None else _validate_digest(value)

    @field_validator("account", "registry_id")
    @classmethod
    def _optional_entity_id(cls, value: str | None) -> str | None:
        return None if value is None else _validate_entity_id(value)


class ObjectStatePayload(AgentTrustModel):
    type: Literal["agent-trust.object_state.v1"] = OBJECT_STATE_TYPE
    object: str = Field(min_length=1, max_length=MAX_ID_LENGTH)
    state: ObjectState
    attributes: dict[str, Any] = Field(default_factory=dict)
    source: str = Field(min_length=1, max_length=128)
    issued_at: int = Field(ge=0)
    expires_at: int = Field(ge=0)

    @model_validator(mode="after")
    def _check_lifetime(self) -> ObjectStatePayload:
        if self.expires_at <= self.issued_at:
            raise ValueError("expires_at must be later than issued_at")
        return self


class AttestationPayload(AgentTrustModel):
    type: Literal["agent-trust.attestation.v1"] = ATTESTATION_TYPE
    definition_digest: str
    environment_digest: str | None = None
    instance: str
    launcher: str | None = None
    measured_at: int = Field(ge=0)
    strength: AttestationField

    _definition = field_validator("definition_digest")(_validate_digest)
    _instance = field_validator("instance")(_validate_entity_id)

    @field_validator("environment_digest")
    @classmethod
    def _environment(cls, value: str | None) -> str | None:
        return None if value is None else _validate_digest(value)

    @field_validator("launcher")
    @classmethod
    def _launcher(cls, value: str | None) -> str | None:
        return None if value is None else _validate_entity_id(value)


def to_payload(value: BaseModel | Mapping[str, Any]) -> dict[str, Any]:
    """Return a JSON-shaped dictionary for a model or mapping."""

    if isinstance(value, BaseModel):
        return value.model_dump(mode="json")
    if isinstance(value, Mapping):
        return dict(value)
    raise TypeError(f"expected a model or mapping, got {type(value).__name__}")


def entity_hash(value: BaseModel | Mapping[str, Any]) -> str:
    """Return the canonical SHA-256 digest of an entity payload."""

    return hashing.canonical_digest(to_payload(value))


def credential_hash(value: BaseModel | Mapping[str, Any]) -> str:
    """Return the canonical SHA-256 digest of a credential payload.

    Hash the exact payload mapping that was signed. If a parsed model is passed,
    its dump includes model defaults and may differ from the bytes on the wire.
    """

    return hashing.canonical_digest(to_payload(value))


def entity_leaves(entities: list[BaseModel | Mapping[str, Any]]) -> tuple[tuple[str, str], ...]:
    """Return sorted ``(id, entity_hash)`` pairs for a set of entities."""

    pairs = []
    for value in entities:
        payload = to_payload(value)
        entity_id = payload.get("id")
        _validate_entity_id(entity_id)
        pairs.append((entity_id, hashing.canonical_digest(payload)))
    pairs.sort(key=lambda pair: pair[0])
    return tuple(pairs)
