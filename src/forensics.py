from src.merkle_tree import MerkleTree
from src.transaction import Transaction


def run_forensics_diff(tx_index: int = 0) -> dict:
    """Compare original vs +1 tampered block to show exact Merkle divergence."""
    orig_txs = [
        Transaction(f"tx-{i}", "alice", "bob", 25 + i, 1700000000 + i)
        for i in range(4)
    ]
    tamp_txs = list(orig_txs)
    t = tamp_txs[tx_index]
    tamp_txs[tx_index] = Transaction(
        t.tx_id, t.sender, t.recipient, t.amount + 1, t.timestamp
    )

    orig_tree = MerkleTree(orig_txs)
    tamp_tree = MerkleTree(tamp_txs)
    p_orig = orig_tree.get_proof_by_tx_id(orig_txs[tx_index].tx_id)
    p_tamp = tamp_tree.get_proof_by_tx_id(tamp_txs[tx_index].tx_id)

    return {
        "target_tx": t.tx_id,
        "amount_change": f"{t.amount} -> {t.amount + 1}",
        "leaf_hash_changed": p_orig.leaf_hash != p_tamp.leaf_hash,
        "root_changed": p_orig.root != p_tamp.root,
        "orig_root": p_orig.root,
        "tamp_root": p_tamp.root,
        "blast_radius": "Leaf -> all ancestor internal nodes -> Merkle Root -> Block Header -> subsequent prev_hash links",
    }


if __name__ == "__main__":
    print(run_forensics_diff())
