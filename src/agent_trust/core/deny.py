"""Stable denial reason codes.

Every verification failure that can reach a policy enforcement point maps to one
of these values. The strings are part of the conformance contract: changing or
removing one is a breaking change.
"""

from __future__ import annotations

from enum import StrEnum


class DenyReason(StrEnum):
    """Stable, machine-readable denial reasons."""

    # Envelope and signature checks.
    ENVELOPE_INVALID = "envelope_invalid"
    UNTRUSTED_KEY = "untrusted_key"
    SIGNATURE_INVALID = "signature_invalid"
    ALGORITHM_NOT_ALLOWED = "algorithm_not_allowed"
    PAYLOAD_TYPE_MISMATCH = "payload_type_mismatch"
    UNSUPPORTED_CRITICAL_EXTENSION = "unsupported_critical_extension"

    # Canonical JSON checks.
    CANONICAL_JSON_INVALID = "canonical_json_invalid"

    # Credential and grant checks.
    CREDENTIAL_INVALID = "credential_invalid"
    CREDENTIAL_EXPIRED = "credential_expired"
    CREDENTIAL_NOT_YET_VALID = "credential_not_yet_valid"
    GRANT_INVALID = "grant_invalid"
    GRANT_EXPIRED = "grant_expired"
    GRANT_NOT_YET_VALID = "grant_not_yet_valid"

    # Proof of possession.
    PROOF_INVALID = "proof_invalid"
    PROOF_EXPIRED = "proof_expired"
    PROOF_NOT_YET_VALID = "proof_not_yet_valid"
    PROOF_BINDING_MISMATCH = "proof_binding_mismatch"
    PROOF_KEY_MISMATCH = "proof_key_mismatch"
    PROOF_REPLAY = "proof_replay"

    # Registry snapshots.
    REGISTRY_SIGNATURE_INVALID = "registry_signature_invalid"
    REGISTRY_ROLLBACK = "registry_rollback"
    REGISTRY_EQUIVOCATION = "registry_equivocation"
    REGISTRY_MISMATCH = "registry_mismatch"
    SNAPSHOT_NOT_YET_VALID = "snapshot_not_yet_valid"
    SNAPSHOT_STALE = "snapshot_stale"
    SNAPSHOT_TOO_OLD = "snapshot_too_old"
    SNAPSHOT_TTL_TOO_LONG = "snapshot_ttl_too_long"
    SNAPSHOT_INVALID = "snapshot_invalid"
    ENTITY_HASH_MISMATCH = "entity_hash_mismatch"
    MERKLE_ROOT_MISMATCH = "merkle_root_mismatch"
    MERKLE_PROOF_INVALID = "merkle_proof_invalid"

    # Directory entities.
    ENTITY_NOT_FOUND = "entity_not_found"
    ENTITY_NOT_ACTIVE = "entity_not_active"
    DEFINITION_DIGEST_MISMATCH = "definition_digest_mismatch"
    DEFINITION_NOT_PUBLISHED = "definition_not_published"
    DEFINITION_PUBLISHER_MISSING = "definition_publisher_missing"
    DEFINITION_PUBLISHER_INVALID = "definition_publisher_invalid"

    # Scope and delegation.
    SCOPE_DENIED = "scope_denied"
    SCOPE_WIDEN_DENIED = "scope_widen_denied"
    DELEGATION_INVALID = "delegation_invalid"
    DELEGATION_DEPTH_EXCEEDED = "delegation_depth_exceeded"
    DELEGATION_EXPIRY_EXCEEDED = "delegation_expiry_exceeded"

    # Launch attestation.
    ATTESTATION_INVALID = "attestation_invalid"
    ATTESTATION_TOO_WEAK = "attestation_too_weak"

    # Object state.
    OBJECT_STATE_SUSPENDED = "object_state_suspended"
    OBJECT_STATE_REVOKED = "object_state_revoked"
    OBJECT_STATE_UNKNOWN = "object_state_unknown"
    OBJECT_STATE_STALE = "object_state_stale"

    # Receipts and policy.
    RECEIPT_INVALID = "receipt_invalid"
    RECEIPT_STALE = "receipt_stale"
    RECEIPT_REQUIRED = "receipt_required"
    CHECKPOINT_INVALID = "checkpoint_invalid"
    TRUST_ANCHOR_SET_INVALID = "trust_anchor_set_invalid"
    CHECKPOINT_STALE = "checkpoint_stale"
    EVIDENCE_TRUNCATED = "evidence_truncated"
    POLICY_DENIED = "policy_denied"
    CLOCK_SKEW = "clock_skew"

    # Generic.
    VERIFICATION_FAILED = "verification_failed"
