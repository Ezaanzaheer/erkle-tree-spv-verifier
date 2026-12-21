"""Unit tests for ASCII Merkle visualizer, HTML audit reporting, and new CLI commands."""

from __future__ import annotations

import contextlib
import io
import tempfile
import unittest
from pathlib import Path

from main import main as cli_main
from src.blockchain import Blockchain
from src.exceptions import PersistenceError, ValidationError
from src.merkle_tree import MerkleTree
from src.reporting import export_html_report, generate_html_report
from src.security_demos import run_all_security_demos
from src.storage import DEFAULT_DATA_DIR
from src.transaction import Transaction
from src.visualizer import MAX_VISUALIZE_LEAVES, render_merkle_tree


class TestProFeatures(unittest.TestCase):
    def test_visualizer_renders_proof_path_and_enforces_limit(self) -> None:
        txs = [
            Transaction(f"tx-{i}", "alice", "bob", i + 1, timestamp=1700000000 + i)
            for i in range(5)
        ]
        tree = MerkleTree(txs)
        proof = tree.get_proof(2)
        rendered = render_merkle_tree(tree, proof=proof, labels=[tx.tx_id for tx in txs])

        self.assertIn("ROOT", rendered)
        self.assertIn("TARGET", rendered)
        self.assertIn("SIBLING-", rendered)
        self.assertIn("tx-2", rendered)
        self.assertIn("status=PASS", rendered)

        too_many = [
            Transaction(f"t-{i}", "a", "b", 1, timestamp=1700000000 + i)
            for i in range(MAX_VISUALIZE_LEAVES + 1)
        ]
        with self.assertRaises(ValidationError):
            render_merkle_tree(MerkleTree(too_many))

    def test_html_report_escapes_xss_and_writes_safely(self) -> None:
        chain = Blockchain(chain_id="<script>alert(1)</script>", difficulty=1)
        chain.add_block(
            [Transaction("tx-0", "alice", "bob", 50, timestamp=1700000000)],
            timestamp=1700000000,
        )
        proof = chain.get_proof(0, 0)
        doc = generate_html_report(
            chain,
            proof=proof,
            benchmark_sizes=(4, 16),
            benchmark_iterations=5,
        )

        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", doc)
        self.assertNotIn("<script>alert(1)</script>", doc)
        expected = f"{len(run_all_security_demos())} / {len(run_all_security_demos())}"
        self.assertIn(expected, doc)

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            out = export_html_report(doc, "audit.html", base_dir=base)
            self.assertTrue(out.exists())
            with self.assertRaises(PersistenceError):
                export_html_report(doc, "../escape.html", base_dir=base)
            with self.assertRaises(PersistenceError):
                export_html_report(doc, "wrong.txt", base_dir=base)

    def test_new_cli_commands_smoke(self) -> None:
        buf = io.StringIO()
        tmp_report = "unit_test_report.html"
        report_path = DEFAULT_DATA_DIR / tmp_report
        try:
            with contextlib.redirect_stdout(buf):
                self.assertEqual(cli_main(["visualize", "--tx-count", "5", "--tx-index", "2"]), 0)
                self.assertEqual(cli_main(["tamper-demo", "--difficulty", "1"]), 0)
                self.assertEqual(
                    cli_main(
                        [
                            "report",
                            "--sizes",
                            "4,16",
                            "--iterations",
                            "5",
                            "--output",
                            tmp_report,
                        ]
                    ),
                    0,
                )
            self.assertTrue(report_path.exists())
        finally:
            report_path.unlink(missing_ok=True)


    def test_interactive_menu_navigation(self) -> None:
        from src.menu import run_interactive_menu

        inputs = iter(["3", "0"])
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = run_interactive_menu(
                cli_main,
                input_fn=lambda _prompt: next(inputs),
                open_browser=False,
            )
        self.assertEqual(rc, 0)
        self.assertIn("TAMPER CAUGHT", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
