from __future__ import annotations

import pytest

from agent_trust import merkle


def digest(byte: str, count: int = 32) -> str:
    return "sha256:" + byte * count


def test_empty_root():
    assert merkle.merkle_root([]) == merkle.EMPTY_ROOT


def test_single_leaf_root_is_leaf():
    leaf = digest("11")
    assert merkle.merkle_root([leaf]) == leaf
    assert merkle.merkle_proof([leaf], 0) == ()
    assert merkle.verify_proof(leaf, (), leaf)


def test_odd_promotion_is_deterministic():
    leaves = [digest("11"), digest("22"), digest("33")]
    root = merkle.merkle_root(leaves)
    assert root == merkle.node_hash(merkle.node_hash(leaves[0], leaves[1]), leaves[2])


@pytest.mark.parametrize("count", [1, 2, 3, 4, 5, 8, 9, 16, 17])
def test_every_proof_verifies(count):
    leaves = [merkle.sha256_digest(bytes([index])) for index in range(count)]
    root = merkle.merkle_root(leaves)
    for index, leaf in enumerate(leaves):
        proof = merkle.merkle_proof(leaves, index)
        assert merkle.verify_proof(leaf, proof, root)


def test_tampered_proof_fails():
    leaves = [digest("11"), digest("22"), digest("33"), digest("44")]
    root = merkle.merkle_root(leaves)
    proof = list(merkle.merkle_proof(leaves, 0))
    proof[0] = merkle.MerkleStep(proof[0].side, digest("55"))
    assert not merkle.verify_proof(leaves[0], proof, root)


def test_tampered_leaf_fails():
    leaves = [digest("11"), digest("22")]
    root = merkle.merkle_root(leaves)
    proof = merkle.merkle_proof(leaves, 0)
    assert not merkle.verify_proof(digest("33"), proof, root)


def test_invalid_index_and_empty_tree():
    with pytest.raises(IndexError):
        merkle.merkle_proof([digest("11")], 1)
    with pytest.raises(ValueError):
        merkle.merkle_proof([], 0)


def test_leaves_for_preserves_input_order():
    entries = [("definition:b", digest("22")), ("definition:a", digest("11"))]
    leaves = merkle.leaves_for(entries)
    assert leaves[0] == merkle.leaf_hash("definition:b", digest("22"))
    assert leaves[1] == merkle.leaf_hash("definition:a", digest("11"))
