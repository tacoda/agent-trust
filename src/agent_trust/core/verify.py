"""Verification primitives for the Agent Trust profile.

Functions here check signatures, time windows, bindings, freshness, delegation,
and Merkle inclusion. They do not consult a registry, issue anything, or make a
policy decision. A caller supplies the clock.

Each failure raises :class:`agent_trust.errors.VerificationError` with a stable
:class:`agent_trust.deny.DenyReason`.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from pydantic import ValidationError

from agent_trust.core import crypto, merkle, models
from agent_trust.core import scope as scope_mod
from agent_trust.core.deny import DenyReason
from agent_trust.core.errors import (
    EnvelopeError,
    UntrustedKeyError,
    VerificationError,
)
from agent_trust.core.hashing import is_digest

_CLOCK_REASONS = {
    "credential": (DenyReason.CREDENTIAL_NOT_YET_VALID, DenyReason.CREDENTIAL_EXPIRED),
    "grant": (DenyReason.GRANT_NOT_YET_VALID, DenyReason.GRANT_EXPIRED),
    "proof": (DenyReason.PROOF_NOT_YET_VALID, DenyReason.PROOF_EXPIRED),
    "object_state": (DenyReason.OBJECT_STATE_STALE, DenyReason.OBJECT_STATE_STALE),
    "attestation": (DenyReason.ATTESTATION_INVALID, DenyReason.ATTESTATION_INVALID),
}


@dataclass(frozen=True)
class SeenSnapshot:
    """Last snapshot state a gate has observed for one registry."""

    registry_id: str
    version: int
    merkle_root: str

    @classmethod
    def from_snapshot(cls, snapshot: models.Snapshot) -> SeenSnapshot:
        return cls(
            registry_id=snapshot.registry_id,
            version=snapshot.version,
            merkle_root=snapshot.merkle_root,
        )


def envelope(
    envelope: Mapping[str, Any],
    payload_type: str,
    trust_store: crypto.TrustStore | Mapping[str, Any],
) -> dict[str, Any]:
    """Verify an envelope and return its payload."""

    return crypto.verify(envelope, payload_type, trust_store)


def credential(
    envelope: Mapping[str, Any],
    trust_store: crypto.TrustStore | Mapping[str, Any],
    *,
    now: int,
    skew: int = 0,
) -> models.CredentialPayload:
    """Verify a credential envelope and its validity window."""

    payload = crypto.verify(envelope, models.CREDENTIAL_TYPE, trust_store)
    value = _parse(models.CredentialPayload, payload, DenyReason.CREDENTIAL_INVALID)
    _check_window(value.iat, value.exp, now, skew, "credential")
    return value


def grant(
    envelope: Mapping[str, Any],
    trust_store: crypto.TrustStore | Mapping[str, Any],
    *,
    now: int,
    skew: int = 0,
) -> models.GrantPayload:
    """Verify a grant envelope and its validity window."""

    payload = crypto.verify(envelope, models.GRANT_TYPE, trust_store)
    value = _parse(models.GrantPayload, payload, DenyReason.GRANT_INVALID)
    _check_window(value.iat, value.exp, now, skew, "grant")
    return value


def snapshot(
    envelope: Mapping[str, Any],
    trust_store: crypto.TrustStore | Mapping[str, Any],
    *,
    now: int,
    last_seen: SeenSnapshot | None = None,
    min_version: int | None = None,
    max_age: int | None = None,
    max_ttl: int | None = None,
    require_proofs_for_partial: bool = True,
) -> models.Snapshot:
    """Verify a signed registry snapshot, its freshness, and its entities."""

    try:
        payload = crypto.verify(envelope, models.SNAPSHOT_TYPE, trust_store)
    except EnvelopeError as exc:
        raise VerificationError(DenyReason.REGISTRY_SIGNATURE_INVALID, str(exc)) from exc

    value = _parse(models.Snapshot, payload, DenyReason.SNAPSHOT_INVALID)

    if value.issued_at > now:
        raise VerificationError(
            DenyReason.SNAPSHOT_NOT_YET_VALID, "snapshot was issued in the future"
        )
    if now >= value.expires_at:
        raise VerificationError(DenyReason.SNAPSHOT_STALE, "snapshot has expired")
    if max_age is not None and now - value.issued_at > max_age:
        raise VerificationError(DenyReason.SNAPSHOT_STALE, "snapshot is older than max_age")
    if max_ttl is not None and value.expires_at - value.issued_at > max_ttl:
        raise VerificationError(
            DenyReason.SNAPSHOT_TTL_TOO_LONG, "snapshot lifetime exceeds max_ttl"
        )
    if min_version is not None and value.version < min_version:
        raise VerificationError(DenyReason.SNAPSHOT_TOO_OLD, "snapshot predates min_version")

    if last_seen is not None:
        if value.registry_id != last_seen.registry_id:
            raise VerificationError(
                DenyReason.REGISTRY_MISMATCH, "snapshot is from another registry"
            )
        if value.version < last_seen.version:
            raise VerificationError(
                DenyReason.REGISTRY_ROLLBACK, "snapshot version moved backwards"
            )
        if value.version == last_seen.version and value.merkle_root != last_seen.merkle_root:
            raise VerificationError(
                DenyReason.REGISTRY_EQUIVOCATION,
                "same version has a different Merkle root",
            )

    leaves: list[str] = []
    partial = len(value.entities) < value.entity_count
    for entry in value.entities:
        _check_entity_hash(entry)
        leaf = merkle.leaf_hash(entry.id, entry.hash)
        leaves.append(leaf)
        if entry.proof is not None:
            steps = tuple(merkle.MerkleStep(step.side, step.hash) for step in entry.proof)
            if not merkle.verify_proof(leaf, steps, value.merkle_root):
                raise VerificationError(
                    DenyReason.MERKLE_PROOF_INVALID,
                    f"invalid inclusion proof for {entry.id}",
                )
        elif partial and require_proofs_for_partial:
            raise VerificationError(
                DenyReason.MERKLE_PROOF_INVALID,
                f"partial snapshot is missing a proof for {entry.id}",
            )

    if not partial:
        expected_root = merkle.merkle_root(leaves)
        if expected_root != value.merkle_root:
            raise VerificationError(
                DenyReason.MERKLE_ROOT_MISMATCH,
                "snapshot Merkle root does not match its entities",
            )

    return value


def proof(
    envelope: Mapping[str, Any],
    *,
    credential: models.CredentialPayload | Mapping[str, Any],
    request: Mapping[str, Any],
    now: int,
    skew: int = 0,
    max_ttl: int | None = None,
) -> models.ProofPayload:
    """Verify a proof of possession and its binding to a credential and request."""

    credential_payload = models.to_payload(credential)
    credential_value = _parse(
        models.CredentialPayload,
        credential_payload,
        DenyReason.CREDENTIAL_INVALID,
    )

    instance_store = crypto.TrustStore.from_public_key(credential_value.key)
    try:
        payload = crypto.verify(envelope, models.PROOF_TYPE, instance_store)
    except UntrustedKeyError as exc:
        raise VerificationError(DenyReason.PROOF_KEY_MISMATCH, str(exc)) from exc
    except EnvelopeError as exc:
        raise VerificationError(DenyReason.PROOF_INVALID, str(exc)) from exc

    value = _parse(models.ProofPayload, payload, DenyReason.PROOF_INVALID)
    _check_window(value.iat, value.exp, now, skew, "proof")
    if max_ttl is not None and value.exp - value.iat > max_ttl:
        raise VerificationError(DenyReason.PROOF_INVALID, "proof lifetime exceeds max_ttl")

    expected_hash = models.credential_hash(credential_payload)
    if value.credential_hash != expected_hash:
        raise VerificationError(
            DenyReason.PROOF_BINDING_MISMATCH,
            "proof is bound to another credential",
        )

    requested = _parse(models.ProofRequest, request, DenyReason.PROOF_BINDING_MISMATCH)
    if (
        value.action != requested.action
        or value.resource != requested.resource
        or value.input_hash != requested.input_hash
    ):
        raise VerificationError(
            DenyReason.PROOF_BINDING_MISMATCH,
            "proof does not cover the requested action, resource, and input",
        )

    return value


def receipt(
    envelope: Mapping[str, Any],
    trust_store: crypto.TrustStore | Mapping[str, Any],
    *,
    now: int,
    skew: int = 0,
    max_age: int | None = None,
) -> models.ReceiptPayload:
    """Verify a gate receipt."""

    payload = crypto.verify(envelope, models.RECEIPT_TYPE, trust_store)
    value = _parse(models.ReceiptPayload, payload, DenyReason.RECEIPT_INVALID)
    if value.at > now + skew:
        raise VerificationError(DenyReason.RECEIPT_INVALID, "receipt timestamp is in the future")
    if max_age is not None and now - value.at > max_age:
        raise VerificationError(DenyReason.RECEIPT_STALE, "receipt is older than max_age")
    return value


def object_state(
    envelope: Mapping[str, Any],
    trust_store: crypto.TrustStore | Mapping[str, Any],
    *,
    now: int,
    skew: int = 0,
) -> models.ObjectStatePayload:
    """Verify a signed object-state statement."""

    payload = crypto.verify(envelope, models.OBJECT_STATE_TYPE, trust_store)
    value = _parse(models.ObjectStatePayload, payload, DenyReason.OBJECT_STATE_UNKNOWN)
    _check_window(value.issued_at, value.expires_at, now, skew, "object_state")
    return value


def attestation(
    envelope: Mapping[str, Any],
    trust_store: crypto.TrustStore | Mapping[str, Any],
    *,
    minimum: models.AttestationStrength,
    now: int | None = None,
    skew: int = 0,
) -> models.AttestationPayload:
    """Verify launch attestation and enforce a minimum strength."""

    payload = crypto.verify(envelope, models.ATTESTATION_TYPE, trust_store)
    value = _parse(models.AttestationPayload, payload, DenyReason.ATTESTATION_INVALID)
    if now is not None and value.measured_at > now + skew:
        raise VerificationError(DenyReason.ATTESTATION_INVALID, "attestation is from the future")
    if not models.attestation_meets(value.strength, minimum):
        raise VerificationError(
            DenyReason.ATTESTATION_TOO_WEAK,
            f"attestation strength {value.strength.value!r} is below {minimum.value!r}",
        )
    return value


def delegation(
    child: models.GrantPayload,
    parent: models.GrantPayload,
    *,
    now: int | None = None,
) -> models.GrantPayload:
    """Verify that ``child`` is a strict attenuation of ``parent``."""

    if now is not None:
        _check_window(parent.iat, parent.exp, now, 0, "grant")
        _check_window(child.iat, child.exp, now, 0, "grant")

    if child.parent != parent.id:
        raise VerificationError(DenyReason.DELEGATION_INVALID, "child grant names another parent")
    if child.exp > parent.exp:
        raise VerificationError(
            DenyReason.DELEGATION_EXPIRY_EXCEEDED,
            "child grant outlives its parent",
        )
    if child.delegation_depth >= parent.delegation_depth:
        raise VerificationError(
            DenyReason.DELEGATION_DEPTH_EXCEEDED,
            "child grant does not consume delegation depth",
        )
    if not scope_mod.subset(child.scope, parent.scope):
        raise VerificationError(
            DenyReason.SCOPE_WIDEN_DENIED,
            "child scope is not a subset of the parent scope",
        )
    if not scope_mod.budget_subset(child.budget, parent.budget):
        raise VerificationError(
            DenyReason.DELEGATION_INVALID, "child budget exceeds the parent budget"
        )
    if child.account not in parent.delegable_to:
        raise VerificationError(
            DenyReason.DELEGATION_INVALID,
            "child account is not in the parent delegable_to list",
        )
    if (
        child.min_registry_version is not None
        and parent.min_registry_version is not None
        and child.min_registry_version < parent.min_registry_version
    ):
        raise VerificationError(
            DenyReason.DELEGATION_INVALID,
            "child grant was issued against an older registry version",
        )
    return child


def checkpoint(
    envelope: Mapping[str, Any],
    trust_store: crypto.TrustStore | Mapping[str, Any],
    *,
    now: int | None = None,
    max_age: int | None = None,
    skew: int = 0,
    expected_gate_id: str | None = None,
) -> models.CheckpointPayload:
    """Verify a signed evidence checkpoint."""

    payload = crypto.verify(envelope, models.EVIDENCE_CHECKPOINT_TYPE, trust_store)
    value = _parse(models.CheckpointPayload, payload, DenyReason.CHECKPOINT_INVALID)
    if expected_gate_id is not None and value.gate != expected_gate_id:
        raise VerificationError(
            DenyReason.CHECKPOINT_INVALID,
            "checkpoint is from another gate",
        )
    if now is not None:
        if value.at > now + skew:
            raise VerificationError(
                DenyReason.CHECKPOINT_INVALID,
                "checkpoint timestamp is in the future",
            )
        if max_age is not None and now - value.at > max_age:
            raise VerificationError(
                DenyReason.CHECKPOINT_STALE,
                "checkpoint is older than max_age",
            )
    return value


def trust_anchor_set(
    envelope: Mapping[str, Any],
    root_store: crypto.TrustStore | Mapping[str, Any],
    *,
    now: int,
    expected_issuer: str | None = None,
) -> models.TrustAnchorSetPayload:
    """Verify a signed trust-anchor rotation set."""

    payload = crypto.verify(envelope, models.TRUST_ANCHOR_SET_TYPE, root_store)
    value = _parse(
        models.TrustAnchorSetPayload,
        payload,
        DenyReason.TRUST_ANCHOR_SET_INVALID,
    )
    if expected_issuer is not None and value.issuer != expected_issuer:
        raise VerificationError(
            DenyReason.TRUST_ANCHOR_SET_INVALID,
            "anchor set is from another issuer",
        )
    if value.issued_at > now:
        raise VerificationError(
            DenyReason.TRUST_ANCHOR_SET_INVALID,
            "anchor set is not valid yet",
        )
    return value


def hardware_quote(
    envelope: Mapping[str, Any],
    trust_store: crypto.TrustStore | Mapping[str, Any],
    *,
    minimum: models.AttestationStrength | str,
    now: int | None = None,
    max_age: int | None = None,
    skew: int = 0,
    definition_digest: str | None = None,
    instance: str | None = None,
    nonce: str | None = None,
) -> models.HardwareQuotePayload:
    """Verify a vendor-signed platform or hardware quote."""

    payload = crypto.verify(envelope, models.HARDWARE_QUOTE_TYPE, trust_store)
    value = _parse(models.HardwareQuotePayload, payload, DenyReason.ATTESTATION_INVALID)
    minimum_strength = models.AttestationStrength(minimum)
    if value.strength not in {
        models.AttestationStrength.PLATFORM,
        models.AttestationStrength.HARDWARE,
    }:
        raise VerificationError(
            DenyReason.ATTESTATION_TOO_WEAK,
            "hardware quote strength is below platform",
        )
    if not models.attestation_meets(value.strength, minimum_strength):
        raise VerificationError(
            DenyReason.ATTESTATION_TOO_WEAK,
            "hardware quote is below the required strength",
        )
    if definition_digest is not None and value.definition_digest != definition_digest:
        raise VerificationError(
            DenyReason.ATTESTATION_INVALID,
            "hardware quote names another definition",
        )
    if instance is not None and value.instance != instance:
        raise VerificationError(
            DenyReason.ATTESTATION_INVALID,
            "hardware quote names another instance",
        )
    if nonce is not None and value.nonce != nonce:
        raise VerificationError(
            DenyReason.ATTESTATION_INVALID,
            "hardware quote nonce does not match the proof",
        )
    if now is not None:
        if value.measured_at > now + skew:
            raise VerificationError(
                DenyReason.ATTESTATION_INVALID,
                "hardware quote timestamp is in the future",
            )
        if max_age is not None and now - value.measured_at > max_age:
            raise VerificationError(
                DenyReason.ATTESTATION_INVALID,
                "hardware quote is older than max_age",
            )
    return value


def definition_publisher(
    definition: models.Definition,
    trust_store: crypto.TrustStore | None = None,
) -> models.DefinitionPublisherPayload:
    """Verify the publisher signature over a definition id and digest.

    The registry record is trusted for current facts. This check adds the
    publisher's own binding, so a registry operator cannot silently point a
    definition at a different digest. Pass a pinned publisher trust store to
    require a specific publisher; otherwise the embedded publisher key is used.
    """

    if not definition.publisher_key or not definition.publisher_signature:
        raise VerificationError(
            DenyReason.DEFINITION_PUBLISHER_MISSING,
            "definition has no publisher signature",
        )
    try:
        public = crypto.decode_public_key(definition.publisher_key)
    except (TypeError, ValueError) as exc:
        raise VerificationError(
            DenyReason.DEFINITION_PUBLISHER_INVALID,
            f"invalid publisher key: {exc}",
        ) from exc
    payload = models.DefinitionPublisherPayload(
        definition=definition.id,
        digest=definition.digest,
    ).model_dump(mode="json")
    envelope = {
        "payload": payload,
        "sig": {
            "alg": public.alg,
            "kid": public.kid,
            "value": definition.publisher_signature,
        },
    }
    store = trust_store or crypto.TrustStore.from_public_key(public)
    verified = crypto.verify(envelope, models.DEFINITION_PUBLISHER_TYPE, store)
    result = _parse(
        models.DefinitionPublisherPayload,
        verified,
        DenyReason.DEFINITION_PUBLISHER_INVALID,
    )
    if result.definition != definition.id or result.digest != definition.digest:
        raise VerificationError(
            DenyReason.DEFINITION_PUBLISHER_INVALID,
            "publisher signature does not bind the definition",
        )
    return result


def entity(payload: Mapping[str, Any] | models.BaseModel) -> models.Entity:
    """Parse and validate a directory entity."""

    return models.parse_entity(payload)


def snapshot_entity(snapshot: models.Snapshot, entity_id: str) -> models.Entity:
    """Return and validate one entity from a verified snapshot."""

    for entry in snapshot.entities:
        if entry.id == entity_id:
            return models.parse_entity(entry.entity)
    raise VerificationError(
        DenyReason.ENTITY_NOT_FOUND, f"entity {entity_id!r} is not in the snapshot"
    )


def effective_scope(
    signed: scope_mod.Scope,
    registry: scope_mod.Scope | None = None,
    ceiling: scope_mod.Scope | None = None,
) -> scope_mod.Scope:
    """Return the conservative intersection of the scope layers."""

    return scope_mod.effective(signed, registry, ceiling)


def _parse(model: type, payload: Mapping[str, Any], reason: DenyReason):
    try:
        return model.model_validate(payload)
    except ValidationError as exc:
        raise VerificationError(reason, f"invalid {model.__name__}: {exc}") from exc


def _check_window(iat: int, exp: int, now: int, skew: int, kind: str) -> None:
    not_yet_valid, expired = _CLOCK_REASONS[kind]
    if iat > now + skew:
        raise VerificationError(not_yet_valid, f"{kind} is not valid yet")
    if now - skew >= exp:
        raise VerificationError(expired, f"{kind} has expired")


def _check_entity_hash(entry: models.SnapshotEntity) -> None:
    expected = models.entity_hash(entry.entity)
    if expected != entry.hash:
        raise VerificationError(
            DenyReason.ENTITY_HASH_MISMATCH,
            f"entity {entry.id!r} hash does not match its payload",
        )
    if is_digest(entry.hash) is False:
        raise VerificationError(DenyReason.ENTITY_HASH_MISMATCH, "entity hash is malformed")
