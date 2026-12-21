import json
import pathlib
import unittest

from src.merkle_tree import MerkleTree, verify_proof
from src.transaction import Transaction


class TestKnownAnswerVectors(unittest.TestCase):
    def test_merkle_root_and_leaf_match_vectors(self):
        vec_path = pathlib.Path(__file__).parent / "vectors.json"
        vec = json.loads(vec_path.read_text(encoding="utf-8"))

        txs = [
            Transaction(f"tx-{i}", "alice", "bob", 10 + i, 1700000000 + i)
            for i in range(vec["tx_count"])
        ]
        tree = MerkleTree(txs)
        proof = tree.get_proof_by_tx_id("tx-0")

        self.assertEqual(proof.root, vec["expected_root"])
        self.assertEqual(proof.leaf_hash, vec["tx_0_leaf_hash"])
        self.assertTrue(verify_proof(proof, vec["expected_root"]))
