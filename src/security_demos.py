"""Educational security attack demonstrations comparing naive vs hardened Merkle verification."""

from __future__ import annotations

import hashlib
import json
import platform
import statistics
import tempfile
import time
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from src.block import Block, BlockHeader, verify_spv_inclusion
from src.blockchain import Blockchain
from src.constants import DEFAULT_HASH_ALGO, PROTOCOL_VERSION
from src.exceptions import PersistenceError, ValidationError
from src.hashing import constant_time_equal, hash_internal, hash_leaf
from src.merkle_tree import MerkleTree, ProofStep, compute_root_from_proof, verify_proof
from src.storage import load_blockchain, load_proof, save_blockchain, save_proof
from src.transaction import Transaction

DEMO_TIMESTAMP: int = 1_700_000_000
_DEMO_TIMESTAMP: int = DEMO_TIMESTAMP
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


def _runtime_env() -> dict[str, str]:
    return {
        "python": platform.python_version(),
        "os": platform.platform(),
        "cpu": platform.processor() or platform.machine() or "unknown",
    }


def demo_second_preimage_confusion() -> DemoResult:
    """Demonstrate leaf/internal node confusion without 0x00/0x01 domain separation."""
    tx_a = Transaction("tx-a", "alice", "bob", 100, timestamp=DEMO_TIMESTAMP)
    tx_b = Transaction("tx-b", "bob", "carol", 200, timestamp=DEMO_TIMESTAMP + 1)

    naive_left = _naive_sha256(tx_a.canonical_bytes())
    naive_right = _naive_sha256(tx_b.canonical_bytes())
    forged_payload = bytes.fromhex(naive_left) + bytes.fromhex(naive_right)
    naive_root = _naive_sha256(forged_payload)
    naive_forged_leaf = _naive_sha256(forged_payload)
    naive_collision = naive_forged_leaf == naive_root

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
        Transaction("tx-0", "alice", "bob", 10, timestamp=DEMO_TIMESTAMP),
        Transaction("tx-1", "bob", "carol", 20, timestamp=DEMO_TIMESTAMP + 1),
        Transaction("tx-2", "carol", "dave", 30, timestamp=DEMO_TIMESTAMP + 2),
    ]
    leaves_3 = [tx.compute_hash() for tx in txs]
    leaves_4_dup = [*leaves_3, leaves_3[-1]]

    tree_3 = MerkleTree.from_leaf_hashes(leaves_3)
    tree_4 = MerkleTree.from_leaf_hashes(leaves_4_dup)
    roots_collide = tree_3.root == tree_4.root

    chain = Blockchain(difficulty=_DEMO_DIFFICULTY)
    block = chain.add_block(txs, timestamp=DEMO_TIMESTAMP)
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
        Transaction("tx-0", "alice", "bob", 100, timestamp=DEMO_TIMESTAMP),
        Transaction("tx-1", "bob", "carol", 250, timestamp=DEMO_TIMESTAMP + 1),
    ]
    chain = Blockchain(difficulty=_DEMO_DIFFICULTY)
    block = chain.add_block(txs, timestamp=DEMO_TIMESTAMP)
    original_proof = block.get_proof(0)

    tampered_tx = replace(txs[0], amount=txs[0].amount + 1)
    tampered_block = replace(block, transactions=(tampered_tx, txs[1]))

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
            f"Changing a single transaction amount from {txs[0].amount} to {tampered_tx.amount} "
            "alters the leaf hash and Merkle root, causing both full-block verification "
            "and SPV proof checks to reject the block."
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
        [Transaction("tx-0", "alice", "bob", 50, timestamp=DEMO_TIMESTAMP)],
        timestamp=DEMO_TIMESTAMP,
    )
    b1 = chain.add_block(
        [Transaction("tx-1", "carol", "dave", 75, timestamp=DEMO_TIMESTAMP + 10)],
        timestamp=DEMO_TIMESTAMP + 10,
    )
    proof_b0 = chain.get_proof(0, 0)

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
    """Run all core educational security attack simulations and return structured results."""
    return (
        demo_second_preimage_confusion(),
        demo_cve_2012_2459_odd_duplication(),
        demo_transaction_tampering(),
        demo_spv_proof_replay(),
    )


def _build_deterministic_demo_chain(difficulty: int = 2) -> Blockchain:
    chain = Blockchain(difficulty=difficulty)
    chain.add_block(
        [
            Transaction(f"tx-{i}", f"user-{i}", f"user-{(i + 1) % 4}", 25 * (i + 1), timestamp=DEMO_TIMESTAMP + i)
            for i in range(4)
        ],
        timestamp=DEMO_TIMESTAMP,
    )
    chain.add_block(
        [
            Transaction(f"tx-b1-{i}", f"user-{i}", f"user-{(i + 2) % 4}", 100 + i * 15, timestamp=DEMO_TIMESTAMP + 10 + i)
            for i in range(2)
        ],
        timestamp=DEMO_TIMESTAMP + 10,
    )
    return chain


def run_full_rebuild_demo(
    chain: Blockchain | None = None,
    difficulty_levels: tuple[int, ...] = (1, 2, 3),
    repeats: int = 10,
) -> dict[str, Any]:
    """Execute a real full-chain PoW rebuild with disk round-trip audit and median timing."""
    if repeats < 2:
        raise ValidationError("repeats must be at least 2 to compute standard deviation.")
    target_chain = _build_deterministic_demo_chain(difficulty=2) if chain is None else chain
    if not target_chain.blocks or target_chain.latest_block is None:
        raise ValidationError("chain must contain at least one block.")

    b0 = target_chain.blocks[0]
    trusted_anchor = target_chain.latest_block.block_hash
    orig_tx = b0.transactions[0]
    tampered_tx = replace(orig_tx, amount=orig_tx.amount + 1)
    tampered_txs = (tampered_tx, *b0.transactions[1:])

    remined_b0 = Block.mine(
        index=b0.header.index,
        prev_hash=b0.header.prev_hash,
        transactions=tampered_txs,
        timestamp=b0.header.timestamp,
        difficulty=target_chain.difficulty,
        chain_id=target_chain.chain_id,
        version=target_chain.version,
        algo=target_chain.algo,
    )
    rebuilt_blocks: list[Block] = [remined_b0]
    for orig_blk in target_chain.blocks[1:]:
        rebuilt_blocks.append(
            Block.mine(
                index=orig_blk.header.index,
                prev_hash=rebuilt_blocks[-1].block_hash,
                transactions=orig_blk.transactions,
                timestamp=orig_blk.header.timestamp,
                difficulty=target_chain.difficulty,
                chain_id=target_chain.chain_id,
                version=target_chain.version,
                algo=target_chain.algo,
            )
        )

    rebuilt_chain = Blockchain(
        chain_id=target_chain.chain_id,
        difficulty=target_chain.difficulty,
        algo=target_chain.algo,
        version=target_chain.version,
        blocks=tuple(rebuilt_blocks),
    )

    naive_audit_passed = len(rebuilt_chain.audit_chain(check_pow=True)) == 0

    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        save_blockchain(rebuilt_chain, "rebuilt_chain.json", base_dir=base)
        reloaded = load_blockchain("rebuilt_chain.json", base_dir=base, verify=True, check_pow=True)
        reloaded_tip = reloaded.latest_block.block_hash if reloaded.latest_block else ""
        disk_audit_passed = len(reloaded.audit_chain(check_pow=True)) == 0 and reloaded_tip == (
            rebuilt_chain.latest_block.block_hash if rebuilt_chain.latest_block else ""
        )

    rebuilt_tip = rebuilt_chain.latest_block.block_hash if rebuilt_chain.latest_block else ""
    anchor_caught = not constant_time_equal(rebuilt_tip, trusted_anchor)
    cascade_remined = (
        len(rebuilt_blocks) > 1
        and rebuilt_blocks[1].header.prev_hash == remined_b0.block_hash
        and rebuilt_blocks[1].block_hash != target_chain.blocks[1].block_hash
    )

    cost_scaling: list[dict[str, Any]] = []
    for diff in difficulty_levels:
        # 1 warm-up run excluded from timing
        mined = Block.mine(
            index=b0.header.index,
            prev_hash=b0.header.prev_hash,
            transactions=tampered_txs,
            timestamp=b0.header.timestamp,
            difficulty=diff,
            chain_id=target_chain.chain_id,
            version=target_chain.version,
            algo=target_chain.algo,
        )
        timings_ms: list[float] = []
        for _ in range(repeats):
            t0 = time.perf_counter()
            mined = Block.mine(
                index=b0.header.index,
                prev_hash=b0.header.prev_hash,
                transactions=tampered_txs,
                timestamp=b0.header.timestamp,
                difficulty=diff,
                chain_id=target_chain.chain_id,
                version=target_chain.version,
                algo=target_chain.algo,
            )
            timings_ms.append((time.perf_counter() - t0) * 1000.0)
        cost_scaling.append(
            {
                "difficulty": diff,
                "nonce": mined.header.nonce,
                "attempts": mined.header.nonce + 1,
                "runs": repeats,
                "median_ms": round(statistics.median(timings_ms), 2),
                "stdev_ms": round(statistics.stdev(timings_ms), 2),
                "elapsed_ms": round(statistics.median(timings_ms), 2),
                "block_hash": mined.block_hash[:16] + "...",
            }
        )

    return {
        "target_tx": orig_tx.tx_id,
        "amount_change": f"{orig_tx.amount} -> {tampered_tx.amount}",
        "orig_b0_hash": b0.block_hash,
        "rebuilt_b0_hash": remined_b0.block_hash,
        "trusted_anchor_tip": trusted_anchor,
        "rebuilt_tip": rebuilt_tip,
        "naive_audit_passed": naive_audit_passed,
        "disk_audit_passed": disk_audit_passed,
        "anchor_caught": anchor_caught,
        "cascade_remined": cascade_remined,
        "env": _runtime_env(),
        "cost_scaling": cost_scaling,
    }


def run_extended_security_checks() -> list[dict[str, Any]]:
    """Run real negative security checks with exact expected exception types."""
    txs = [
        Transaction(f"tx-{i}", "alice", "bob", 10 + i, timestamp=DEMO_TIMESTAMP + i)
        for i in range(4)
    ]
    tree = MerkleTree(txs)
    proof = tree.get_proof_by_tx_id("tx-0")
    baseline_ok = verify_proof(proof, tree.root)

    # 1. Sibling hash tamper
    step0 = proof.steps[0]
    bad_sib_hash = ("0" if step0.sibling_hash[0] != "0" else "1") + step0.sibling_hash[1:]
    tampered_sib_step = ProofStep(sibling_hash=bad_sib_hash, position=step0.position)
    tampered_sib_proof = replace(proof, steps=(tampered_sib_step, *proof.steps[1:]))
    sibling_hash_blocked = baseline_ok and not verify_proof(tampered_sib_proof, tree.root)

    # 2. Direction / side flip tamper
    flipped_pos = "right" if step0.position == "left" else "left"
    flipped_step = ProofStep(sibling_hash=step0.sibling_hash, position=flipped_pos)
    flipped_proof = replace(proof, steps=(flipped_step, *proof.steps[1:]))
    direction_flip_blocked = baseline_ok and not verify_proof(flipped_proof, tree.root)

    # 3. Fake transaction not in tree
    fake_tx = Transaction("tx-fake", "mallory", "bob", 999, timestamp=DEMO_TIMESTAMP + 99)
    fake_leaf = fake_tx.compute_hash()
    fake_proof = replace(proof, leaf_hash=fake_leaf)
    fake_tx_blocked = (
        baseline_ok
        and fake_leaf != proof.leaf_hash
        and not verify_proof(fake_proof, tree.root)
    )

    # 4. Malformed JSON / duplicate keys / missing schema / unknown version with exact exception checks
    rejected_all = True
    tested_cases = 0
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        save_proof(proof, "valid_proof.json", base_dir=base)
        loaded_valid = load_proof("valid_proof.json", base_dir=base)
        if not verify_proof(loaded_valid, tree.root):
            rejected_all = False

        chain_cases: tuple[tuple[str, str, type[Exception]], ...] = (
            ("bad_syntax.json", "{bad json", PersistenceError),
            ("dup_keys.json", '{"version":"1.0","version":"1.0"}', PersistenceError),
            ("missing_fields.json", json.dumps({"blocks": []}), ValidationError),
            (
                "bad_chain_version.json",
                json.dumps({"version": "9.9", "algo": "sha256", "chain_id": "demo", "difficulty": 1, "blocks": []}),
                ValidationError,
            ),
        )
        for name, raw, expected_exc in chain_cases:
            tested_cases += 1
            (base / name).write_text(raw, encoding="utf-8")
            try:
                load_blockchain(name, base_dir=base, verify=True, check_pow=False)
                rejected_all = False
            except expected_exc:
                pass

        bad_proof_payload = proof.to_dict()
        bad_proof_payload["version"] = "9.9"
        tested_cases += 1
        (base / "bad_proof_version.json").write_text(json.dumps(bad_proof_payload), encoding="utf-8")
        try:
            load_proof("bad_proof_version.json", base_dir=base)
            rejected_all = False
        except ValidationError:
            pass

    # 5. chain_id isolation inside BlockHeader.compute_hash()
    h_alpha = BlockHeader(
        index=0,
        prev_hash="0" * 64,
        merkle_root=tree.root,
        timestamp=DEMO_TIMESTAMP,
        nonce=0,
        difficulty=1,
        tx_count=len(txs),
        chain_id="chain-alpha",
        version=PROTOCOL_VERSION,
        algo=DEFAULT_HASH_ALGO,
    )
    h_beta = replace(h_alpha, chain_id="chain-beta")
    chain_id_isolated = h_alpha.compute_hash() != h_beta.compute_hash()

    return [
        {
            "name": "sibling_hash_tamper",
            "blocked": sibling_hash_blocked,
            "detail": "1 hex nibble flipped in sibling_hash rejected by verify_proof()",
        },
        {
            "name": "direction_flip_tamper",
            "blocked": direction_flip_blocked,
            "detail": f"position flipped {step0.position!r} -> {flipped_pos!r} rejected by verify_proof()",
        },
        {
            "name": "fake_transaction_inclusion",
            "blocked": fake_tx_blocked,
            "detail": f"non-member tx-fake ({fake_leaf[:12]}...) rejected by verify_proof()",
        },
        {
            "name": "malformed_json_schema_version",
            "blocked": rejected_all,
            "detail": f"{tested_cases} invalid files raised exact PersistenceError/ValidationError",
        },
        {
            "name": "chain_id_header_hash_isolation",
            "blocked": chain_id_isolated,
            "detail": "chain-alpha vs chain-beta yield distinct 0x02 header hashes",
        },
    ]
