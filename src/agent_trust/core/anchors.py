"""Signed trust-anchor rotation metadata.

An anchor set is signed by a current root. It lists active, expiring, revoked,
and successor anchors. A verifier builds a new TrustStore from the active set at
a chosen time.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from agent_trust.core import crypto, models


def payload(
    issuer: str,
    anchors: Sequence[models.AnchorEntry | Mapping[str, Any]],
    *,
    issued_at: int,
) -> dict[str, Any]:
    return models.TrustAnchorSetPayload(
        issuer=issuer,
        issued_at=issued_at,
        anchors=[models.AnchorEntry.model_validate(anchor) for anchor in anchors],
    ).model_dump(mode="json")


def sign(
    issuer: str,
    anchors: Sequence[models.AnchorEntry | Mapping[str, Any]],
    key: crypto.KeyPair,
    *,
    issued_at: int,
) -> dict[str, Any]:
    return crypto.sign(
        payload(issuer, anchors, issued_at=issued_at),
        models.TRUST_ANCHOR_SET_TYPE,
        key,
    )


def active_anchors(
    anchor_set: models.TrustAnchorSetPayload,
    *,
    now: int,
) -> list[models.AnchorEntry]:
    return [
        anchor
        for anchor in anchor_set.anchors
        if not anchor.revoked
        and anchor.not_before <= now
        and (anchor.not_after is None or now < anchor.not_after)
    ]


def trust_store(
    anchor_set: models.TrustAnchorSetPayload,
    *,
    now: int,
) -> crypto.TrustStore:
    store = crypto.TrustStore(required_algs=crypto.PQ_ALGS)
    for anchor in active_anchors(anchor_set, now=now):
        store.add(anchor.kid, anchor.public_key)
    return store
