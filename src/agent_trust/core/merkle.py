r"""Deterministic Merkle trees for registry snapshots.

Leaf and node hashes are domain-separated::

    leaf = sha256(0x00 || id_utf8 || 0x00 || entity_digest_bytes)
    node = sha256(0x01 || left_bytes || right_bytes)

An odd node is promoted unchanged to the next level. It is never duplicated,
so a tree cannot be reinterpreted by adding an extra leaf. The empty root is
``sha256(b"agent-trust.merkle.v1.empty")``.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Literal, NamedTuple

from agent_trust.core.hashing import parse_digest, sha256_digest

EMPTY_ROOT = sha256_digest(b"agent-trust.merkle.v1.empty")


class MerkleStep(NamedTuple):
    """One sibling step in a Merkle inclusion proof."""

    side: Literal["left", "right"]
    hash: str


def leaf_hash(entity_id: str, entity_digest: str) -> str:
    """Return the leaf hash for one entity."""

    if not isinstance(entity_id, str) or not entity_id:
        raise ValueError("entity id must be a non-empty string")
    return sha256_digest(
        b"\x00" + entity_id.encode("utf-8") + b"\x00" + parse_digest(entity_digest)
    )


def node_hash(left: str, right: str) -> str:
    """Return the parent hash of two child hashes."""

    return sha256_digest(b"\x01" + parse_digest(left) + parse_digest(right))


def leaves_for(entries: Sequence[tuple[str, str]]) -> tuple[str, ...]:
    """Build ordered leaves from ``(entity_id, entity_digest)`` pairs."""

    return tuple(leaf_hash(entity_id, digest) for entity_id, digest in entries)


def merkle_root(leaves: Sequence[str]) -> str:
    """Return the root for an ordered sequence of leaf hashes."""

    if not leaves:
        return EMPTY_ROOT
    level = list(leaves)
    for leaf in level:
        parse_digest(leaf)
    while len(level) > 1:
        next_level: list[str] = []
        for index in range(0, len(level) - 1, 2):
            next_level.append(node_hash(level[index], level[index + 1]))
        if len(level) % 2:
            next_level.append(level[-1])
        level = next_level
    return level[0]


def merkle_proof(leaves: Sequence[str], index: int) -> tuple[MerkleStep, ...]:
    """Return the inclusion proof for ``leaves[index]``."""

    if not leaves:
        raise ValueError("cannot prove inclusion in an empty tree")
    if index < 0 or index >= len(leaves):
        raise IndexError("leaf index out of range")

    level = list(leaves)
    position = index
    proof: list[MerkleStep] = []

    while len(level) > 1:
        if position % 2 == 0:
            if position + 1 < len(level):
                proof.append(MerkleStep("right", level[position + 1]))
        else:
            proof.append(MerkleStep("left", level[position - 1]))

        next_level: list[str] = []
        for cursor in range(0, len(level) - 1, 2):
            next_level.append(node_hash(level[cursor], level[cursor + 1]))
        if len(level) % 2:
            next_level.append(level[-1])
        level = next_level
        position //= 2

    return tuple(proof)


def verify_proof(leaf: str, proof: Sequence[MerkleStep], root: str) -> bool:
    """Return whether ``proof`` connects ``leaf`` to ``root``."""

    try:
        current = leaf
        parse_digest(current)
        for step in proof:
            if step.side == "left":
                current = node_hash(step.hash, current)
            elif step.side == "right":
                current = node_hash(current, step.hash)
            else:
                return False
        return current == root
    except (TypeError, ValueError):
        return False
