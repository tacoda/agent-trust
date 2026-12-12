"""Definition publisher signatures.

A publisher signs the definition id and digest. The registry stores the
publisher public key and the signature value in the definition record. The
authority and gate can then check that the digest the registry published is the
digest the publisher signed.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from agent_trust.core import crypto, models


def payload(definition_id: str, digest: str) -> dict[str, Any]:
    return models.DefinitionPublisherPayload(
        definition=definition_id,
        digest=digest,
    ).model_dump(mode="json")


def sign(
    definition_id: str,
    digest: str,
    key: crypto.KeyPair,
) -> dict[str, Any]:
    return crypto.sign(
        payload(definition_id, digest),
        models.DEFINITION_PUBLISHER_TYPE,
        key,
    )


def fields(
    definition_id: str,
    digest: str,
    key: crypto.KeyPair,
) -> dict[str, str]:
    envelope = sign(definition_id, digest, key)
    return {
        "publisher_key": key.public_text,
        "publisher_signature": str(envelope["sig"]["value"]),
    }


def record(
    definition: Mapping[str, Any],
    key: crypto.KeyPair,
) -> dict[str, Any]:
    """Return a copy of a definition record with publisher fields."""

    value = dict(definition)
    value.update(fields(str(value["id"]), str(value["digest"]), key))
    return value
