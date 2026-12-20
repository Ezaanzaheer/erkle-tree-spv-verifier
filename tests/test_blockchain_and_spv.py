"""Unit tests for Block mining, SPV verification, Blockchain auditing, and fail-closed loading."""

from __future__ import annotations

import unittest
from dataclasses import replace

from src.block import verify_spv_inclusion
from src.blockchain import Blockchain
from src.constants import GENESIS_PREV_HASH
from src.exceptions import IntegrityError, ValidationError
from src.merkle_tree import MerkleTree
from src.transaction import Transaction


class TestBlockchainAndSPV(unittest.TestCase):
    def setUp(self) -> None:
        self.txs0 = [
            Transaction("tx-0", "alice", "bob", 100, timestamp=1700000000),
            Transaction("tx-1", "bob", "carol", 50, timestamp=1700000001),
            Transaction("tx-2", "carol", "dave", 25, timestamp=1700000002),
        ]
        self.txs1 = [
            Transaction("tx-3", "dave", "erin", 75, timestamp=1700000010),
        ]
        self.chain = Blockchain(difficulty=2)
        self.b0 = self.chain.add_block(self.txs0, timestamp=1700000000)
        self.b1 = self.chain.add_block(self.txs1, timestamp=1700000010)

    def test_valid_chain_links_pow_and_roundtrip(self) -> None:
        self.assertEqual(self.chain.height, 2)
        self.assertEqual(self.b0.header.prev_hash, GENESIS_PREV_HASH)
        self.assertEqual(self.b1.header.prev_hash, self.b0.block_hash)
        self.assertTrue(self.b0.block_hash.startswith("00"))
        self.assertTrue(self.chain.verify_chain())

        rebuilt = Blockchain.from_dict(self.chain.to_dict())
        self.assertTrue(rebuilt.verify_chain())
        self.assertEqual(rebuilt.height, 2)

    def test_monotonic_timestamp_enforced(self) -> None:
        with self.assertRaises(ValidationError):
            self.chain.add_block(self.txs1, timestamp=1700000005)

    def test_spv_inclusion_and_replay_rejection(self) -> None:
        proof0 = self.chain.get_proof(0, 1)
        self.assertTrue(
            verify_spv_inclusion(
                self.b0.header,
                self.b0.block_hash,
                proof0,
                leaf_hash=self.txs0[1].compute_hash(),
            )
        )
        self.assertFalse(verify_spv_inclusion(self.b1.header, self.b1.block_hash, proof0))

        leaves3 = [tx.compute_hash() for tx in self.txs0]
        tree4 = MerkleTree.from_leaf_hashes([*leaves3, leaves3[-1]])
        self.assertEqual(tree4.root, self.b0.header.merkle_root)
        forged_proof = tree4.get_proof(3)
        self.assertFalse(
            verify_spv_inclusion(self.b0.header, self.b0.block_hash, forged_proof)
        )

    def test_tampering_detected_by_audit_and_fail_closed_from_dict(self) -> None:
        tampered_tx = Transaction("tx-0", "alice", "evil", 9999, timestamp=1700000000)
        bad_b0 = replace(self.b0, transactions=(tampered_tx, self.txs0[1], self.txs0[2]))
        bad_chain = Blockchain(difficulty=2, blocks=(bad_b0, self.b1))

        self.assertFalse(bad_chain.verify_chain())
        self.assertEqual(len(bad_chain.audit_chain()), 1)

        with self.assertRaises(IntegrityError):
            Blockchain.from_dict(bad_chain.to_dict())


if __name__ == "__main__":
    unittest.main()
