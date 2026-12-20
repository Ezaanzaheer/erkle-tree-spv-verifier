"""Unit tests for hardened storage, security attack demos, benchmarks, and CLI."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from main import main as cli_main
from src.benchmarks import export_benchmarks_csv, run_benchmarks
from src.blockchain import Blockchain
from src.exceptions import IntegrityError, PersistenceError
from src.security_demos import run_all_security_demos
from src.storage import (
    load_blockchain,
    load_json_safe,
    load_proof,
    resolve_safe_path,
    save_blockchain,
    save_proof,
)
from src.transaction import Transaction


class TestStorageDemosAndCLI(unittest.TestCase):
    def test_storage_roundtrip_and_security_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            chain = Blockchain(difficulty=1)
            txs = [
                Transaction("tx-0", "alice", "bob", 100, timestamp=1700000000),
                Transaction("tx-1", "bob", "carol", 200, timestamp=1700000001),
            ]
            chain.add_block(txs, timestamp=1700000000)
            proof = chain.get_proof(0, 0)

            saved_chain = save_blockchain(chain, "chain.json", base_dir=base)
            save_proof(proof, "proof.json", base_dir=base)

            loaded_chain = load_blockchain("chain.json", base_dir=base)
            loaded_proof = load_proof("proof.json", base_dir=base)
            self.assertTrue(loaded_chain.verify_chain())
            self.assertTrue(loaded_chain.verify_tx_inclusion(0, loaded_proof))

            for bad_path in ("../escape.json", "notes.txt", "CON.json", "file:ads.json"):
                with self.assertRaises(PersistenceError):
                    resolve_safe_path(bad_path, base_dir=base)

            (base / "dup.json").write_text('{"a": 1, "a": 2}', encoding="utf-8")
            (base / "nan.json").write_text('{"x": NaN}', encoding="utf-8")
            (base / "deep.json").write_text("[" * 25 + "]" * 25, encoding="utf-8")

            with self.assertRaises(PersistenceError):
                load_json_safe("dup.json", base_dir=base)
            with self.assertRaises(PersistenceError):
                load_json_safe("nan.json", base_dir=base)
            with self.assertRaises(PersistenceError):
                load_json_safe("deep.json", base_dir=base)
            with self.assertRaises(PersistenceError):
                load_json_safe("chain.json", base_dir=base, max_bytes=16)

            raw = json.loads(saved_chain.read_text(encoding="utf-8"))
            raw["blocks"][0]["transactions"][0]["amount"] = 999999
            (base / "tampered.json").write_text(json.dumps(raw), encoding="utf-8")
            with self.assertRaises(IntegrityError):
                load_blockchain("tampered.json", base_dir=base)

    def test_security_demos_all_pass(self) -> None:
        results = run_all_security_demos()
        self.assertEqual(len(results), 4)
        for result in results:
            self.assertTrue(result.vulnerability_reproduced, result.name)
            self.assertTrue(result.hardened_blocked, result.name)

    def test_benchmarks_and_csv_export(self) -> None:
        rows = run_benchmarks((4, 16), iterations=5)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0].tree_depth, 2)
        self.assertEqual(rows[1].tree_depth, 4)

        with tempfile.TemporaryDirectory() as tmp:
            csv_path = export_benchmarks_csv(rows, "bench.csv", base_dir=Path(tmp))
            lines = csv_path.read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(lines), 3)
            self.assertTrue(lines[0].startswith("leaf_count,tree_depth,"))

    def test_cli_smoke_commands(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(cli_main(["demo", "--difficulty", "1", "--no-save"]), 0)
            self.assertEqual(cli_main(["security-demos"]), 0)
            self.assertEqual(
                cli_main(["benchmark", "--sizes", "4,16", "--iterations", "5", "--no-save"]),
                0,
            )


if __name__ == "__main__":
    unittest.main()
