"""Regression tests for determinism, extended checks, full-rebuild anchor, menu option 8, and chain_id."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from main import main as cli_main
from src.block import BlockHeader, verify_spv_inclusion
from src.blockchain import Blockchain
from src.constants import DEFAULT_HASH_ALGO, PROTOCOL_VERSION
from src.exceptions import PersistenceError, ValidationError
from src.menu import run_interactive_menu
from src.merkle_tree import MerkleTree
from src.security_demos import (
    DEMO_TIMESTAMP,
    run_extended_security_checks,
    run_full_rebuild_demo,
)
from src.storage import load_blockchain, load_proof, save_proof
from src.transaction import Transaction


class TestAuditFixes(unittest.TestCase):
    def test_demo_cli_is_deterministic(self) -> None:
        buf1, buf2 = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(buf1):
            rc1 = cli_main(["demo", "--difficulty", "1", "--no-save"])
        with contextlib.redirect_stdout(buf2):
            rc2 = cli_main(["demo", "--difficulty", "1", "--no-save"])
        self.assertEqual(rc1, 0)
        self.assertEqual(rc2, 0)
        self.assertEqual(buf1.getvalue(), buf2.getvalue())

    def test_extended_security_checks_all_blocked(self) -> None:
        results = run_extended_security_checks()
        self.assertEqual(len(results), 5)
        for item in results:
            self.assertTrue(item["blocked"], f"Check failed: {item}")

    def test_full_rebuild_naive_passes_anchor_catches(self) -> None:
        res = run_full_rebuild_demo(difficulty_levels=(1, 2))
        self.assertTrue(res["naive_audit_passed"])
        self.assertTrue(res["disk_audit_passed"])
        self.assertTrue(res["anchor_caught"])
        self.assertIn("python", res["env"])
        self.assertTrue(res["cascade_remined"])
        self.assertNotEqual(res["orig_b0_hash"], res["rebuilt_b0_hash"])
        for row in res["cost_scaling"]:
            self.assertGreaterEqual(row["attempts"], 1)
            self.assertEqual(row["runs"], 10)
            self.assertIn("median_ms", row)

    def test_chain_id_changes_header_hash(self) -> None:
        h1 = BlockHeader(
            index=0,
            prev_hash="0" * 64,
            merkle_root="a" * 64,
            timestamp=DEMO_TIMESTAMP,
            nonce=0,
            difficulty=1,
            tx_count=1,
            chain_id="chain-one",
            version=PROTOCOL_VERSION,
            algo=DEFAULT_HASH_ALGO,
        )
        h2 = replace(h1, chain_id="chain-two")
        self.assertNotEqual(h1.compute_hash(), h2.compute_hash())

    def test_menu_option_8_and_dynamic_range(self) -> None:
        inputs = iter(["8", "9", "10", "99", "0"])
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = run_interactive_menu(
                cli_main,
                input_fn=lambda _p: next(inputs),
                open_browser=False,
            )
        out = buf.getvalue()
        self.assertEqual(rc, 0)
        self.assertNotIn("Invalid option: '8'", out)
        self.assertIn("ANCHOR CAUGHT", out)
        self.assertIn("PDF generated:", out)
        self.assertIn("Invalid selection. Enter a number from 0 to 10.", out)
    def test_storage_rejects_malformed_and_unknown_version(self) -> None:
        tx = Transaction("tx-0", "alice", "bob", 10, timestamp=DEMO_TIMESTAMP)
        proof = MerkleTree([tx]).get_proof(0)
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            save_proof(proof, "ok.json", base_dir=base)
            self.assertEqual(load_proof("ok.json", base_dir=base).root, proof.root)

            (base / "broken.json").write_text("{not json", encoding="utf-8")
            with self.assertRaises(PersistenceError):
                load_blockchain("broken.json", base_dir=base, verify=True, check_pow=False)

            bad_ver = proof.to_dict()
            bad_ver["version"] = "9.9"
            (base / "bad_ver.json").write_text(json.dumps(bad_ver), encoding="utf-8")
            with self.assertRaises(ValidationError):
                load_proof("bad_ver.json", base_dir=base)

    def test_odd_leaf_duplication_matches_code_and_spv_blocks_forgery(self) -> None:
        txs = [
            Transaction(f"tx-{i}", "alice", "bob", 10 + i, timestamp=DEMO_TIMESTAMP + i)
            for i in range(3)
        ]
        leaves_3 = [t.compute_hash() for t in txs]
        leaves_4 = [*leaves_3, leaves_3[-1]]
        tree_3 = MerkleTree.from_leaf_hashes(leaves_3)
        tree_4 = MerkleTree.from_leaf_hashes(leaves_4)
        self.assertEqual(tree_3.root, tree_4.root)

        chain = Blockchain(difficulty=1)
        block = chain.add_block(txs, timestamp=DEMO_TIMESTAMP)
        self.assertFalse(
            verify_spv_inclusion(block.header, block.block_hash, tree_4.get_proof(3), leaf_hash=leaves_3[-1])
        )

    def test_batch_spv_proofs_for_all_leaves_in_odd_block(self) -> None:
        txs = [
            Transaction(f"tx-{i}", "alice", "bob", 5 + i, timestamp=DEMO_TIMESTAMP + i)
            for i in range(7)
        ]
        chain = Blockchain(difficulty=1)
        block = chain.add_block(txs, timestamp=DEMO_TIMESTAMP)
        for idx, tx in enumerate(txs):
            proof = block.get_proof(idx)
            self.assertTrue(
                verify_spv_inclusion(block.header, block.block_hash, proof, leaf_hash=tx.compute_hash())
            )


if __name__ == "__main__":
    unittest.main()
