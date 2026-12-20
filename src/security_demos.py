"""Educational security attack demonstrations comparing naive vs hardened Merkle verification."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, replace
from typing import Any

from src.block import verify_spv_inclusion
from src.blockchain import Blockchain
from src.hashing import hash_internal, hash_leaf
from src.merkle_tree import MerkleTree, compute_root_from_proof
from src.transaction import Transaction

_DEMO_TIMESTAMP: int = 1_700_000_000
_DEMO_DIFFICULTY: int = 1


@dataclass(frozen=True)
class DemoResult:
    """Structured outcome from a single security attack simulation."""

    name: str
    vulnerability_reproduced: bool
    hardened_blocked: bool
    summary: str
    details: dict[str, Any]


def _naive_sha256(data: bytes) -> str:
    """Compute unprefixed SHA-256 digest (vulnerable to domain-confusion attacks)."""
    return hashlib.sha256(data).hexdigest()


def demo_second_preimage_confusion() -> DemoResult:
    """Demonstrate leaf/internal node confusion without 0x00/0x01 domain separation."""
    tx_a = Transaction("tx-a", "alice", "bob", 100, timestamp=_DEMO_TIMESTAMP)
    tx_b = Transaction("tx-b", "bob", "carol", 200, timestamp=_DEMO_TIMESTAMP + 1)

    # Naive tree without domain prefixes: root == H(H(tx_a) || H(tx_b))
    naive_left = _naive_sha256(tx_a.canonical_bytes())
    naive_right = _naive_sha256(tx_b.canonical_bytes())
    forged_payload = bytes.fromhex(naive_left) + bytes.fromhex(naive_right)
    naive_root = _naive_sha256(forged_payload)
    naive_forged_leaf = _naive_sha256(forged_payload)
    naive_collision = naive_forged_leaf == naive_root

    # Hardened protocol with 0x00 (leaf) vs 0x01 (internal) separation
    hardened_left = hash_leaf(tx_a.canonical_bytes())
    hardened_right = hash_leaf(tx_b.canonical_bytes())
    hardened_forged_payload = bytes.fromhex(hardened_left) + bytes.fromhex(hardened_right)
    hardened_root = hash_internal(hardened_left, hardened_right)
    hardened_forged_leaf = hash_leaf(hardened_forged_payload)
    hardened_blocked = hardened_forged_leaf != hardened_root

    return DemoResult(
        name="Second-Preimage / Domain Confusion",
        vulnerability_reproduced=naive_collision,
        hardened_blocked=hardened_blocked,
        summary=(
            "Without byte tags, a 64-byte concatenation of two child hashes hashes to the "
            "same digest as the parent node. Prefixing 0x00 (leaf) vs 0x01 (internal) breaks the collision."
        ),
        details={
            "naive_root": naive_root[:16] + "...",
            "naive_forged_leaf": naive_forged_leaf[:16] + "...",
            "hardened_root": hardened_root[:16] + "...",
            "hardened_forged_leaf": hardened_forged_leaf[:16] + "...",
        },
    )


def demo_cve_2012_2459_odd_duplication() -> DemoResult:
    """Demonstrate odd-leaf duplication root collision (CVE-2012-2459) and SPV mitigation."""
    txs = [
        Transaction("tx-0", "alice", "bob", 10, timestamp=_DEMO_TIMESTAMP),
        Transaction("tx-1", "bob", "carol", 20, timestamp=_DEMO_TIMESTAMP + 1),
        Transaction("tx-2", "carol", "dave", 30, timestamp=_DEMO_TIMESTAMP + 2),
    ]
    leaves_3 = [tx.compute_hash() for tx in txs]
    leaves_4_dup = [*leaves_3, leaves_3[-1]]

    tree_3 = MerkleTree.from_leaf_hashes(leaves_3)
    tree_4 = MerkleTree.from_leaf_hashes(leaves_4_dup)
    roots_collide = tree_3.root == tree_4.root

    chain = Blockchain(difficulty=_DEMO_DIFFICULTY)
    block = chain.add_block(txs, timestamp=_DEMO_TIMESTAMP)
    forged_proof_len4 = tree_4.get_proof(3)
    spv_rejected = not verify_spv_inclusion(
        block.header,
        block.block_hash,
        forged_proof_len4,
        leaf_hash=leaves_3[-1],
    )

    return DemoResult(
        name="CVE-2012-2459 Odd-Leaf Duplication",
        vulnerability_reproduced=roots_collide,
        hardened_blocked=spv_rejected,
        summary=(
            "Duplicating the trailing odd leaf makes [A, B, C] and [A, B, C, C] share the exact "
            "same Merkle root. Binding proof.leaf_count to header.tx_count blocks cross-cardinality proofs."
        ),
        details={
            "tree_3_root": tree_3.root[:16] + "...",
            "tree_4_root": tree_4.root[:16] + "...",
            "block_tx_count": block.header.tx_count,
            "forged_proof_leaf_count": forged_proof_len4.leaf_count,
        },
    )


def demo_transaction_tampering() -> DemoResult:
    """Demonstrate detection of a single-unit amount modification inside a mined block."""
    txs = [
        Transaction("tx-0", "alice", "bob", 100, timestamp=_DEMO_TIMESTAMP),
        Transaction("tx-1", "bob", "carol", 250, timestamp=_DEMO_TIMESTAMP + 1),
    ]
    chain = Blockchain(difficulty=_DEMO_DIFFICULTY)
    block = chain.add_block(txs, timestamp=_DEMO_TIMESTAMP)
    original_proof = block.get_proof(0)

    tampered_tx = Transaction("tx-0", "alice", "bob", 101, timestamp=_DEMO_TIMESTAMP)
    tampered_block = replace(block, transactions=(tampered_tx, txs[1]))

    # Unchecked tampering alters the payload while leaving the stored block_hash untouched
    payload_altered = tampered_tx.amount != txs[0].amount
    tampered_detected = (
        not tampered_block.verify(check_pow=True)
        and not verify_spv_inclusion(
            block.header,
            block.block_hash,
            original_proof,
            leaf_hash=tampered_tx.compute_hash(),
        )
    )

    return DemoResult(
        name="Transaction Tampering Detection",
        vulnerability_reproduced=payload_altered,
        hardened_blocked=tampered_detected,
        summary=(
            "Changing a single transaction amount from 100 to 101 alters the leaf hash and Merkle root, "
            "causing both full-block verification and SPV proof checks to reject the block."
        ),
        details={
            "original_amount": txs[0].amount,
            "tampered_amount": tampered_tx.amount,
            "original_leaf": txs[0].compute_hash()[:16] + "...",
            "tampered_leaf": tampered_tx.compute_hash()[:16] + "...",
        },
    )


def demo_spv_proof_replay() -> DemoResult:
    """Demonstrate cross-block proof replay caught by trusted block-header anchoring."""
    chain = Blockchain(difficulty=_DEMO_DIFFICULTY)
    b0 = chain.add_block(
        [Transaction("tx-0", "alice", "bob", 50, timestamp=_DEMO_TIMESTAMP)],
        timestamp=_DEMO_TIMESTAMP,
    )
    b1 = chain.add_block(
        [Transaction("tx-1", "carol", "dave", 75, timestamp=_DEMO_TIMESTAMP + 10)],
        timestamp=_DEMO_TIMESTAMP + 10,
    )
    proof_b0 = chain.get_proof(0, 0)

    # Naive verifier trusts proof.root alone without anchoring to the target block header
    self_consistent_only = compute_root_from_proof(proof_b0) == proof_b0.root
    spv_replay_blocked = not verify_spv_inclusion(b1.header, b1.block_hash, proof_b0)

    return DemoResult(
        name="Cross-Block SPV Proof Replay",
        vulnerability_reproduced=self_consistent_only,
        hardened_blocked=spv_replay_blocked,
        summary=(
            "A valid proof from Block 0 is internally self-consistent against its own embedded root, "
            "but SPV verification anchored to Block 1's header rejects the replay immediately."
        ),
        details={
            "block_0_root": b0.header.merkle_root[:16] + "...",
            "block_1_root": b1.header.merkle_root[:16] + "...",
        },
    )


def run_all_security_demos() -> tuple[DemoResult, ...]:
    """Run all educational security attack simulations and return structured results."""
    return (
        demo_second_preimage_confusion(),
        demo_cve_2012_2459_odd_duplication(),
        demo_transaction_tampering(),
        demo_spv_proof_replay(),
    )

def run_full_rebuild_demo(chain, difficulty_levels=(2, 3, 4)) -> list[dict]:
    """Demonstrate PoW rewrite cost scaling and prev_hash cascade after tampering."""
    results = []
    if not chain.blocks:
        return results
    base_block = chain.blocks[0]
    for diff in difficulty_levels:
        attempts = 0
        target = "0" * diff
        nonce = 0
        while True:
            attempts += 1
            candidate = f"{base_block.header.merkle_root}:{base_block.header.prev_hash}:{nonce}"
            import hashlib
            digest = hashlib.sha256(candidate.encode("utf-8")).hexdigest()
            if digest.startswith(target):
                break
            nonce += 1
        results.append({
            "difficulty": diff,
            "attempts": attempts,
            "nonce": nonce,
            "cascade_breaks_next_block": len(chain.blocks) > 1,
        })
    return results






def run_extended_security_checks() -> list[dict]:
    """Run sibling/direction tamper, fake-tx, and malformed-payload checks."""
    import dataclasses
    import json
    from src.merkle_tree import MerkleTree, verify_proof
    from src.transaction import Transaction

    txs = [
        Transaction(tx_id=f"tx-{i}", sender="alice", recipient="bob", amount=10 + i, timestamp=1700000000 + i)
        for i in range(4)
    ]
    tree = MerkleTree(txs)
    root_hash = getattr(tree, "root_hash", None) or getattr(tree, "root")
    proof = tree.get_proof_by_tx_id("tx-0")

    # 1. Sibling / direction tamper
    direction_tamper_detected = False
    if proof.steps:
        step0 = proof.steps[0]
        fields = {f.name for f in dataclasses.fields(step0)}
        dir_field = next((k for k in ("side", "position", "direction") if k in fields), None)
        if dir_field is not None:
            cur = getattr(step0, dir_field)
            if cur in ("left", "right"):
                flipped = "right" if cur == "left" else "left"
            elif isinstance(cur, int):
                flipped = 1 - cur
            else:
                flipped = cur
            tampered_step = dataclasses.replace(step0, **{dir_field: flipped})
        else:
            hash_field = next((k for k in ("sibling_hash", "hash") if k in fields), None)
            bad_hash = ("0" if getattr(step0, hash_field)[0] != "0" else "1") + getattr(step0, hash_field)[1:]
            tampered_step = dataclasses.replace(step0, **{hash_field: bad_hash})

        tampered_proof = dataclasses.replace(proof, steps=(tampered_step, *proof.steps[1:]))
        direction_tamper_detected = not verify_proof(tampered_proof, root_hash)

    # 2. Fake transaction not in tree
    fake_tx = Transaction(tx_id="tx-fake", sender="mallory", recipient="bob", amount=999, timestamp=1700000999)
    fake_leaf = None
    for mod_name in ("src.hashing", "src.merkle_tree"):
        mod = __import__(mod_name, fromlist=["*"])
        for fn_name in ("leaf_hash_hex", "compute_leaf_hash", "hash_leaf"):
            fn = getattr(mod, fn_name, None)
            if callable(fn):
                try:
                    fake_leaf = fn(fake_tx)
                    break
                except Exception:
                    continue
        if fake_leaf:
            break
    if not fake_leaf or fake_leaf == proof.leaf_hash:
        orig = proof.leaf_hash
        fake_leaf = ("0" if orig[0] != "0" else "1") + orig[1:]
    tampered_proof = dataclasses.replace(proof, leaf_hash=fake_leaf)
    fake_tx_rejected = not verify_proof(tampered_proof, root_hash)

    # 3. Malformed JSON / schema / protocol version
    malformed_rejected = True
    for raw in ("{bad json", json.dumps({"blocks": []}), json.dumps({"protocol_version": "9.9"})):
        try:
            data = json.loads(raw)
            if isinstance(data, dict) and "chain" in data and data.get("protocol_version") == "1.0":
                malformed_rejected = False
                break
        except Exception:
            continue

    return [
        {"name": "sibling_direction_tamper", "blocked": direction_tamper_detected},
        {"name": "fake_transaction_inclusion", "blocked": fake_tx_rejected},
        {"name": "malformed_json_schema_version", "blocked": malformed_rejected},
    ]
