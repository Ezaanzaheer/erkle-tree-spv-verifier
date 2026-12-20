"""Unit tests for domain-separated hashing, canonical JSON, and Transaction validation."""

from __future__ import annotations

import unittest
from dataclasses import FrozenInstanceError

from src.constants import MAX_JSON_DEPTH
from src.exceptions import ValidationError
from src.hashing import (
    canonical_json_bytes,
    constant_time_equal,
    hash_header,
    hash_internal,
    hash_leaf,
    validate_algo,
    validate_hex_hash,
)
from src.transaction import Transaction


class TestHashingAndTransaction(unittest.TestCase):
    def test_domain_separation_prevents_cross_type_collision(self) -> None:
        left = hash_leaf(b"tx-left")
        right = hash_leaf(b"tx-right")
        concat_children = bytes.fromhex(left) + bytes.fromhex(right)

        self.assertNotEqual(hash_leaf(b"same"), hash_header(b"same"))
        self.assertNotEqual(hash_internal(left, right), hash_leaf(concat_children))
        self.assertNotEqual(hash_internal(left, right), hash_header(concat_children))

    def test_canonical_json_is_key_order_independent(self) -> None:
        a = canonical_json_bytes({"z": 1, "a": {"y": 2, "x": 3}})
        b = canonical_json_bytes({"a": {"x": 3, "y": 2}, "z": 1})
        self.assertEqual(a, b)

    def test_canonical_json_rejects_nan_and_excessive_depth(self) -> None:
        with self.assertRaises(ValidationError):
            canonical_json_bytes({"bad": float("nan")})

        nested: object = "leaf"
        for _ in range(MAX_JSON_DEPTH + 2):
            nested = [nested]
        with self.assertRaises(ValidationError):
            canonical_json_bytes(nested)

    def test_algo_and_hex_validation(self) -> None:
        self.assertEqual(validate_algo("SHA-256"), "SHA-256")
        with self.assertRaises(ValidationError):
            validate_algo("MD5")

        valid_hex = "a" * 64
        self.assertEqual(validate_hex_hash(valid_hex), valid_hex)
        with self.assertRaises(ValidationError):
            validate_hex_hash("A" * 64)
        with self.assertRaises(ValidationError):
            validate_hex_hash("abc")

    def test_constant_time_equal(self) -> None:
        self.assertTrue(constant_time_equal("deadbeef", "deadbeef"))
        self.assertFalse(constant_time_equal("deadbeef", "deadbeee"))

    def test_transaction_roundtrip_and_immutability(self) -> None:
        tx = Transaction("tx-1", "alice", "bob", 250, timestamp=1700000000, memo="rent")
        rebuilt = Transaction.from_dict(tx.to_dict())
        self.assertEqual(tx, rebuilt)
        self.assertEqual(tx.compute_hash(), rebuilt.compute_hash())

        with self.assertRaises(FrozenInstanceError):
            tx.amount = 999  # type: ignore[misc]

    def test_transaction_rejects_invalid_inputs(self) -> None:
        with self.assertRaises(ValidationError):
            Transaction("tx-1", "alice", "bob", True)  # type: ignore[arg-type]
        with self.assertRaises(ValidationError):
            Transaction("tx-1", "alice", "bob", 0)
        with self.assertRaises(ValidationError):
            Transaction(" tx-1", "alice", "bob", 10)
        with self.assertRaises(ValidationError):
            Transaction("tx-1", "alice", "bob", 10, memo="bad\nnewline")
        with self.assertRaises(ValidationError):
            Transaction.from_dict({"tx_id": "tx-1", "sender": "a", "recipient": "b"})
        with self.assertRaises(ValidationError):
            Transaction.from_dict(
                {
                    "tx_id": "tx-1",
                    "sender": "a",
                    "recipient": "b",
                    "amount": 10,
                    "unexpected": 1,
                }
            )


if __name__ == "__main__":
    unittest.main()
