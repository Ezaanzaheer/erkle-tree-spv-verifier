import unittest

from src.bundle import build_bundle, verify_bundle
from src.transaction import Transaction


class TestSpvBundle(unittest.TestCase):
    def test_bundle_roundtrip_and_tamper_detection(self):
        txs = [
            Transaction(f"tx-{i}", "alice", "bob", 10 + i, 1700000000 + i)
            for i in range(4)
        ]
        bundle = build_bundle(txs, "tx-1", block_height=1)
        ok, reason = verify_bundle(bundle)
        self.assertTrue(ok, reason)

        tampered = dict(bundle)
        tampered["merkle_root"] = "0" * 64
        ok2, reason2 = verify_bundle(tampered)
        self.assertFalse(ok2)
        self.assertEqual(reason2, "bundle_digest_mismatch")
