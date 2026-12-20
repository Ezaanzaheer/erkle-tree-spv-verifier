"""SPV BlockHeader, Block model, lightweight PoW mining, and proof-anchored verification."""

from __future__ import annotations

import time
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from src.constants import (
    DEFAULT_CHAIN_ID,
    DEFAULT_HASH_ALGO,
    DEFAULT_POW_DIFFICULTY,
    HEX_HASH_LENGTH,
    MAX_BLOCK_SIZE_BYTES,
    MAX_STRING_FIELD_LENGTH,
    MAX_TX_PER_BLOCK,
    PROTOCOL_VERSION,
    SUPPORTED_VERSIONS,
)
from src.exceptions import IntegrityError, ValidationError
from src.hashing import (
    canonical_json_bytes,
    constant_time_equal,
    hash_header,
    validate_algo,
    validate_hex_hash,
)
from src.merkle_tree import MerkleProof, MerkleTree, verify_proof
from src.transaction import Transaction

_HEADER_FIELDS: frozenset[str] = frozenset(
    {
        "version",
        "algo",
        "chain_id",
        "index",
        "prev_hash",
        "merkle_root",
        "timestamp",
        "nonce",
        "difficulty",
        "tx_count",
    }
)
_BLOCK_FIELDS: frozenset[str] = frozenset({"header", "transactions", "block_hash"})


def validate_int_range(
    value: Any,
    field_name: str,
    *,
    min_value: int,
    max_value: int | None = None,
) -> int:
    """Validate strict integer bounds while rejecting booleans."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"{field_name} must be an integer.")
    if value < min_value:
        raise ValidationError(f"{field_name} must be at least {min_value}.")
    if max_value is not None and value > max_value:
        raise ValidationError(f"{field_name} must be at most {max_value}.")
    return value


def validate_chain_id(value: Any) -> str:
    """Validate non-empty chain identifier without control characters or edge whitespace."""
    if not isinstance(value, str):
        raise ValidationError("chain_id must be a string.")
    if len(value) > MAX_STRING_FIELD_LENGTH:
        raise ValidationError(
            f"chain_id exceeds maximum length of {MAX_STRING_FIELD_LENGTH}."
        )
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValidationError("chain_id must not contain control characters.")
    if not value.strip() or value != value.strip():
        raise ValidationError("chain_id must be non-empty without edge whitespace.")
    return value


def _validate_version(version: Any) -> str:
    """Validate protocol version against allowlist."""
    if not isinstance(version, str) or version not in SUPPORTED_VERSIONS:
        raise ValidationError(f"Unsupported protocol version: {version!r}.")
    return version


@dataclass(frozen=True)
class BlockHeader:
    """Compact SPV-compatible block header hashed with domain tag 0x02."""

    index: int
    prev_hash: str
    merkle_root: str
    timestamp: int
    nonce: int
    difficulty: int
    tx_count: int
    chain_id: str = DEFAULT_CHAIN_ID
    version: str = PROTOCOL_VERSION
    algo: str = DEFAULT_HASH_ALGO

    def __post_init__(self) -> None:
        _validate_version(self.version)
        validate_algo(self.algo)
        validate_chain_id(self.chain_id)
        validate_int_range(self.index, "index", min_value=0)
        validate_hex_hash(self.prev_hash, "prev_hash")
        validate_hex_hash(self.merkle_root, "merkle_root")
        validate_int_range(self.timestamp, "timestamp", min_value=0)
        validate_int_range(self.nonce, "nonce", min_value=0)
        validate_int_range(self.difficulty, "difficulty", min_value=0, max_value=HEX_HASH_LENGTH)
        validate_int_range(self.tx_count, "tx_count", min_value=1, max_value=MAX_TX_PER_BLOCK)

    def to_dict(self) -> dict[str, Any]:
        """Serialize header fields to a plain dictionary matching the protocol schema."""
        return {
            "version": self.version,
            "algo": self.algo,
            "chain_id": self.chain_id,
            "index": self.index,
            "prev_hash": self.prev_hash,
            "merkle_root": self.merkle_root,
            "timestamp": self.timestamp,
            "nonce": self.nonce,
            "difficulty": self.difficulty,
            "tx_count": self.tx_count,
        }

    def canonical_bytes(self) -> bytes:
        """Serialize the header into deterministic canonical UTF-8 JSON bytes."""
        return canonical_json_bytes(self.to_dict())

    def compute_hash(self) -> str:
        """Compute domain-separated header hash: SHA256(0x02 || canonical_json)."""
        return hash_header(self.canonical_bytes(), algo=self.algo)

    def meets_pow(self, block_hash: str | None = None) -> bool:
        """Check whether the digest has at least `difficulty` leading hex zeros."""
        digest = (
            self.compute_hash()
            if block_hash is None
            else validate_hex_hash(block_hash, "block_hash")
        )
        return digest.startswith("0" * self.difficulty)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> BlockHeader:
        """Build and strictly validate a BlockHeader from a dictionary."""
        if not isinstance(data, dict):
            raise ValidationError("BlockHeader data must be a dictionary.")
        keys = set(data.keys())
        if keys != _HEADER_FIELDS:
            missing = sorted(_HEADER_FIELDS - keys)
            extra = sorted(keys - _HEADER_FIELDS)
            raise ValidationError(
                f"Invalid BlockHeader fields (missing={missing}, extra={extra})."
            )
        return cls(
            index=data["index"],
            prev_hash=data["prev_hash"],
            merkle_root=data["merkle_root"],
            timestamp=data["timestamp"],
            nonce=data["nonce"],
            difficulty=data["difficulty"],
            tx_count=data["tx_count"],
            chain_id=data["chain_id"],
            version=data["version"],
            algo=data["algo"],
        )


def verify_spv_inclusion(
    header: BlockHeader,
    expected_block_hash: str,
    proof: MerkleProof,
    *,
    leaf_hash: str | None = None,
    check_pow: bool = True,
) -> bool:
    """Verify a Merkle inclusion proof using only a compact SPV BlockHeader."""
    if not isinstance(header, BlockHeader):
        raise ValidationError("header must be a BlockHeader instance.")
    validate_hex_hash(expected_block_hash, "expected_block_hash")
    if not isinstance(proof, MerkleProof):
        raise ValidationError("proof must be a MerkleProof instance.")
    if leaf_hash is not None:
        validate_hex_hash(leaf_hash, "leaf_hash")

    if proof.algo != header.algo or proof.version != header.version:
        return False
    if proof.leaf_count != header.tx_count:
        return False
    if not constant_time_equal(header.compute_hash(), expected_block_hash):
        return False
    if check_pow and not header.meets_pow(expected_block_hash):
        return False
    return verify_proof(proof, header.merkle_root, leaf_hash=leaf_hash)


@dataclass(frozen=True)
class Block:
    """Immutable block pairing an SPV header, its transactions, and header hash."""

    header: BlockHeader
    transactions: tuple[Transaction, ...]
    block_hash: str

    def __post_init__(self) -> None:
        if not isinstance(self.header, BlockHeader):
            raise ValidationError("header must be a BlockHeader instance.")
        if not isinstance(self.transactions, tuple) or not all(
            isinstance(tx, Transaction) for tx in self.transactions
        ):
            raise ValidationError("transactions must be a tuple of Transaction instances.")
        if not self.transactions:
            raise ValidationError("Block must contain at least one transaction.")
        if len(self.transactions) > MAX_TX_PER_BLOCK:
            raise ValidationError(
                f"Transaction count {len(self.transactions)} exceeds limit of {MAX_TX_PER_BLOCK}."
            )
        if self.header.tx_count != len(self.transactions):
            raise ValidationError(
                f"header.tx_count ({self.header.tx_count}) must match transaction count ({len(self.transactions)})."
            )
        validate_hex_hash(self.block_hash, "block_hash")
        serialized_size = len(canonical_json_bytes(self.to_dict()))
        if serialized_size > MAX_BLOCK_SIZE_BYTES:
            raise ValidationError(
                f"Block serialized size ({serialized_size} bytes) exceeds limit of {MAX_BLOCK_SIZE_BYTES} bytes."
            )

    def build_tree(self) -> MerkleTree:
        """Rebuild the MerkleTree over this block's transactions."""
        return MerkleTree(self.transactions, algo=self.header.algo)

    def get_proof(self, leaf_index: int) -> MerkleProof:
        """Generate an inclusion proof for the transaction at leaf_index."""
        return self.build_tree().get_proof(leaf_index)

    def get_proof_by_tx_id(self, tx_id: str) -> MerkleProof:
        """Generate an inclusion proof by transaction ID."""
        return self.build_tree().get_proof_by_tx_id(tx_id)

    def verify_spv_proof(
        self,
        proof: MerkleProof,
        *,
        leaf_hash: str | None = None,
        check_pow: bool = True,
    ) -> bool:
        """Verify an inclusion proof against this block's header (SPV mode)."""
        return verify_spv_inclusion(
            self.header,
            self.block_hash,
            proof,
            leaf_hash=leaf_hash,
            check_pow=check_pow,
        )

    def assert_valid(self, *, check_pow: bool = True) -> None:
        """Raise IntegrityError if Merkle root, block hash, or PoW fails verification."""
        tree = self.build_tree()
        if not constant_time_equal(tree.root, self.header.merkle_root):
            raise IntegrityError("Merkle root mismatch: block transactions were altered.")
        computed_hash = self.header.compute_hash()
        if not constant_time_equal(computed_hash, self.block_hash):
            raise IntegrityError("Block hash mismatch: header or block_hash was altered.")
        if check_pow and not self.header.meets_pow(self.block_hash):
            raise IntegrityError(
                f"Block hash does not satisfy PoW difficulty {self.header.difficulty}."
            )

    def verify(self, *, check_pow: bool = True) -> bool:
        """Return True if the block passes Merkle, header hash, and optional PoW checks."""
        try:
            self.assert_valid(check_pow=check_pow)
        except IntegrityError:
            return False
        return True

    def to_dict(self) -> dict[str, Any]:
        """Serialize the full block into a JSON-compatible dictionary."""
        return {
            "header": self.header.to_dict(),
            "transactions": [tx.to_dict() for tx in self.transactions],
            "block_hash": self.block_hash,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Block:
        """Build and strictly validate a Block schema from a dictionary."""
        if not isinstance(data, dict):
            raise ValidationError("Block data must be a dictionary.")
        keys = set(data.keys())
        if keys != _BLOCK_FIELDS:
            missing = sorted(_BLOCK_FIELDS - keys)
            extra = sorted(keys - _BLOCK_FIELDS)
            raise ValidationError(
                f"Invalid Block fields (missing={missing}, extra={extra})."
            )
        serialized_size = len(canonical_json_bytes(data))
        if serialized_size > MAX_BLOCK_SIZE_BYTES:
            raise ValidationError(
                f"Block serialized size ({serialized_size} bytes) exceeds limit of {MAX_BLOCK_SIZE_BYTES} bytes."
            )
        raw_txs = data["transactions"]
        if not isinstance(raw_txs, list):
            raise ValidationError("Block 'transactions' field must be a list.")
        header = BlockHeader.from_dict(data["header"])
        transactions = tuple(Transaction.from_dict(item) for item in raw_txs)
        return cls(header=header, transactions=transactions, block_hash=data["block_hash"])

    @classmethod
    def mine(
        cls,
        *,
        index: int,
        prev_hash: str,
        transactions: Sequence[Transaction],
        timestamp: int | None = None,
        difficulty: int = DEFAULT_POW_DIFFICULTY,
        chain_id: str = DEFAULT_CHAIN_ID,
        version: str = PROTOCOL_VERSION,
        algo: str = DEFAULT_HASH_ALGO,
        max_nonce: int = 10_000_000,
    ) -> Block:
        """Build the Merkle Tree and mine a valid nonce satisfying PoW difficulty."""
        _validate_version(version)
        validate_algo(algo)
        validate_chain_id(chain_id)
        validate_int_range(index, "index", min_value=0)
        validate_hex_hash(prev_hash, "prev_hash")
        validate_int_range(difficulty, "difficulty", min_value=0, max_value=HEX_HASH_LENGTH)
        validate_int_range(max_nonce, "max_nonce", min_value=0)
        ts = (
            int(time.time())
            if timestamp is None
            else validate_int_range(timestamp, "timestamp", min_value=0)
        )

        if isinstance(transactions, (str, bytes)) or not isinstance(transactions, Sequence):
            raise ValidationError("transactions must be a sequence of Transaction instances.")
        tx_tuple = tuple(transactions)
        tree = MerkleTree(tx_tuple, algo=algo)
        merkle_root = tree.root

        header_dict: dict[str, Any] = {
            "version": version,
            "algo": algo,
            "chain_id": chain_id,
            "index": index,
            "prev_hash": prev_hash,
            "merkle_root": merkle_root,
            "timestamp": ts,
            "nonce": max_nonce,
            "difficulty": difficulty,
            "tx_count": len(tx_tuple),
        }
        estimated_size = len(
            canonical_json_bytes(
                {
                    "header": header_dict,
                    "transactions": [tx.to_dict() for tx in tx_tuple],
                    "block_hash": "0" * HEX_HASH_LENGTH,
                }
            )
        )
        if estimated_size > MAX_BLOCK_SIZE_BYTES:
            raise ValidationError(
                f"Block size exceeds limit of {MAX_BLOCK_SIZE_BYTES} bytes."
            )

        target = "0" * difficulty
        for nonce in range(max_nonce + 1):
            header_dict["nonce"] = nonce
            digest = hash_header(canonical_json_bytes(header_dict), algo=algo)
            if digest.startswith(target):
                header = BlockHeader(
                    index=index,
                    prev_hash=prev_hash,
                    merkle_root=merkle_root,
                    timestamp=ts,
                    nonce=nonce,
                    difficulty=difficulty,
                    tx_count=len(tx_tuple),
                    chain_id=chain_id,
                    version=version,
                    algo=algo,
                )
                return cls(header=header, transactions=tx_tuple, block_hash=digest)

        raise IntegrityError(
            f"Failed to satisfy PoW difficulty {difficulty} within max_nonce={max_nonce}."
        )