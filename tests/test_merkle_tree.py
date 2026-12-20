"""Unit tests for MerkleTree construction, inclusion proofs, and tamper rejection."""

from __future__ import annotations

import unittest

from src.exceptions import ProofError, ValidationError
from src.merkle_tree import MerkleProof, MerkleTree, ProofStep, verify_proof
from src.transaction import Transaction


def _make_txs(count: int) -> list[Transaction]:
    return [
        Transaction(f"tx-{i}", "alice", "bob", i + 1, timestamp=1700000000 + i)
        for i in range(count)
    ]


class TestMerkleTree(unittest.TestCase):
    def test_all_cardinalities_verify_every_leaf(self) -> None:
        for size in (1, 2, 3, 4, 5, 7, 8, 9):
            txs = _make_txs(size)
            tree = MerkleTree(txs)
            self.assertEqual(tree.leaf_count, size)
            for idx, tx in enumerate(txs):
                proof = tree.get_proof(idx)
                self.assertTrue(verify_proof(proof, tree.root, leaf_hash=tx.compute_hash()))
                self.assertEqual(MerkleProof.from_dict(proof.to_dict()), proof)

    def test_empty_tree_rejected(self) -> None:
        with self.assertRaises(ValidationError):
            MerkleTree([])

    def test_get_proof_by_tx_id_and_duplicate_handling(self) -> None:
        txs = _make_txs(3)
        tree = MerkleTree(txs)
        proof = tree.get_proof_by_tx_id("tx-1")
        self.assertEqual(proof.leaf_index, 1)
        self.assertTrue(verify_proof(proof, tree.root))

        with self.assertRaises(ProofError):
            tree.get_proof_by_tx_id("missing")

        dup_tree = MerkleTree([txs[0], txs[0]])
        with self.assertRaises(ProofError):
            dup_tree.get_proof_by_tx_id("tx-0")

    def test_tampered_proofs_rejected(self) -> None:
        txs = _make_txs(3)
        tree = MerkleTree(txs)
        proof = tree.get_proof(2)

        bad_dir = MerkleProof(
            proof.leaf_index,
            proof.leaf_count,
            proof.leaf_hash,
            proof.root,
            (ProofStep(proof.steps[0].sibling_hash, "left"), proof.steps[1]),
        )
        self.assertFalse(verify_proof(bad_dir, tree.root))

        bad_odd_dup = MerkleProof(
            proof.leaf_index,
            proof.leaf_count,
            proof.leaf_hash,
            proof.root,
            (ProofStep(txs[0].compute_hash(), "right"), proof.steps[1]),
        )
        self.assertFalse(verify_proof(bad_odd_dup, tree.root))

        truncated = MerkleProof(
            proof.leaf_index,
            proof.leaf_count,
            proof.leaf_hash,
            proof.root,
            (proof.steps[0],),
        )
        self.assertFalse(verify_proof(truncated, tree.root))

        self.assertFalse(verify_proof(proof, tree.root, leaf_hash=txs[0].compute_hash()))
        self.assertFalse(verify_proof(proof, "0" * 64))


if __name__ == "__main__":
    unittest.main()
