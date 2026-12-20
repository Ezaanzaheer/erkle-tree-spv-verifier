"""Blockchain container with genesis linking, full auditing, and SPV verification."""

from __future__ import annotations

import time
from collections.abc import Sequence
from typing import Any

from src.block import (
    Block,
    BlockHeader,
    validate_chain_id,
    validate_int_range,
    verify_spv_inclusion,
)
from src.constants import (
    DEFAULT_CHAIN_ID,
    DEFAULT_HASH_ALGO,
    DEFAULT_POW_DIFFICULTY,
    GENESIS_PREV_HASH,
    HEX_HASH_LENGTH,
    PROTOCOL_VERSION,
    SUPPORTED_VERSIONS,
)
from src.exceptions import IntegrityError, ValidationError
from src.hashing import constant_time_equal, validate_algo
from src.merkle_tree import MerkleProof
from src.transaction import Transaction

_CHAIN_FIELDS: frozenset[str] = frozenset(
    {"version", "algo", "chain_id", "difficulty", "blocks"}
)


class Blockchain:
    """Ordered chain of SPV-header blocks secured by SHA-256 links and PoW."""

    def __init__(
        self,
        *,
        chain_id: str = DEFAULT_CHAIN_ID,
        difficulty: int = DEFAULT_POW_DIFFICULTY,
        algo: str = DEFAULT_HASH_ALGO,
        version: str = PROTOCOL_VERSION,
        blocks: Sequence[Block] | None = None,
    ) -> None:
        if not isinstance(version, str) or version not in SUPPORTED_VERSIONS:
            raise ValidationError(f"Unsupported protocol version: {version!r}.")
        validate_algo(algo)
        validate_chain_id(chain_id)
        validate_int_range(difficulty, "difficulty", min_value=0, max_value=HEX_HASH_LENGTH)

        self._chain_id: str = chain_id
        self._difficulty: int = difficulty
        self._algo: str = algo
        self._version: str = version
        self._blocks: list[Block] = []

        if blocks is not None:
            if isinstance(blocks, (str, bytes)) or not isinstance(blocks, Sequence):
                raise ValidationError("blocks must be a sequence of Block instances.")
            if not all(isinstance(block, Block) for block in blocks):
                raise ValidationError("All items in blocks must be Block instances.")
            self._blocks = list(blocks)

    @property
    def chain_id(self) -> str:
        """Return the chain identifier."""
        return self._chain_id

    @property
    def difficulty(self) -> int:
        """Return the required leading-zero hex PoW difficulty."""
        return self._difficulty

    @property
    def algo(self) -> str:
        """Return the hashing algorithm enforced across this chain."""
        return self._algo

    @property
    def version(self) -> str:
        """Return the protocol version enforced across this chain."""
        return self._version

    @property
    def height(self) -> int:
        """Return the number of blocks currently in the chain."""
        return len(self._blocks)

    @property
    def blocks(self) -> tuple[Block, ...]:
        """Return an immutable snapshot tuple of all blocks."""
        return tuple(self._blocks)

    @property
    def headers(self) -> tuple[BlockHeader, ...]:
        """Return compact SPV headers for all blocks."""
        return tuple(block.header for block in self._blocks)

    @property
    def latest_block(self) -> Block | None:
        """Return the tip block, or None if the chain is empty."""
        return self._blocks[-1] if self._blocks else None

    def add_block(
        self,
        transactions: Sequence[Transaction],
        *,
        timestamp: int | None = None,
        max_nonce: int = 10_000_000,
    ) -> Block:
        """Mine and append a new block linked to the current chain tip."""
        index = len(self._blocks)
        prev_hash = GENESIS_PREV_HASH if index == 0 else self._blocks[-1].block_hash

        if timestamp is None:
            ts = int(time.time())
            if self._blocks and ts < self._blocks[-1].header.timestamp:
                ts = self._blocks[-1].header.timestamp
        else:
            ts = validate_int_range(timestamp, "timestamp", min_value=0)
            if self._blocks and ts < self._blocks[-1].header.timestamp:
                raise ValidationError(
                    f"Block timestamp ({ts}) cannot precede previous block timestamp ({self._blocks[-1].header.timestamp})."
                )

        block = Block.mine(
            index=index,
            prev_hash=prev_hash,
            transactions=transactions,
            timestamp=ts,
            difficulty=self._difficulty,
            chain_id=self._chain_id,
            version=self._version,
            algo=self._algo,
            max_nonce=max_nonce,
        )
        self._blocks.append(block)
        return block

    def append_block(self, block: Block, *, check_pow: bool = True) -> None:
        """Validate a pre-mined block strictly against the chain tip before appending."""
        if not isinstance(block, Block):
            raise ValidationError("block must be a Block instance.")
        idx = len(self._blocks)
        errors = self._check_block_rules(idx, block, check_pow=check_pow)
        if errors:
            raise IntegrityError(errors[0])
        self._blocks.append(block)

    def _check_block_rules(self, idx: int, block: Block, *, check_pow: bool) -> list[str]:
        """Validate chain-policy, link, timestamp, and cryptographic rules for one block."""
        errors: list[str] = []
        header = block.header
        if header.index != idx:
            errors.append(
                f"Block {idx}: header.index mismatch (expected {idx}, got {header.index})."
            )
        if header.chain_id != self._chain_id:
            errors.append(
                f"Block {idx}: chain_id mismatch (expected {self._chain_id!r}, got {header.chain_id!r})."
            )
        if header.version != self._version:
            errors.append(
                f"Block {idx}: version mismatch (expected {self._version!r}, got {header.version!r})."
            )
        if header.algo != self._algo:
            errors.append(
                f"Block {idx}: algo mismatch (expected {self._algo!r}, got {header.algo!r})."
            )
        if header.difficulty != self._difficulty:
            errors.append(
                f"Block {idx}: difficulty mismatch (expected {self._difficulty}, got {header.difficulty})."
            )
        if idx == 0:
            if not constant_time_equal(header.prev_hash, GENESIS_PREV_HASH):
                errors.append("Block 0: genesis prev_hash must be all zeros.")
        else:
            prev_block = self._blocks[idx - 1]
            if not constant_time_equal(header.prev_hash, prev_block.block_hash):
                errors.append(f"Block {idx}: prev_hash does not match Block {idx - 1} block_hash.")
            if header.timestamp < prev_block.header.timestamp:
                errors.append(
                    f"Block {idx}: timestamp {header.timestamp} precedes Block {idx - 1} timestamp {prev_block.header.timestamp}."
                )
        try:
            block.assert_valid(check_pow=check_pow)
        except IntegrityError as exc:
            errors.append(f"Block {idx}: {exc}")
        return errors

    def get_block(self, index: int) -> Block:
        """Retrieve a block by index with strict bounds validation."""
        validate_int_range(index, "block_index", min_value=0)
        if index >= len(self._blocks):
            raise ValidationError(
                f"block_index {index} out of bounds for chain height {len(self._blocks)}."
            )
        return self._blocks[index]

    def get_header(self, index: int) -> BlockHeader:
        """Retrieve the compact SPV header for the block at index."""
        return self.get_block(index).header

    def get_proof(self, block_index: int, tx_index: int) -> MerkleProof:
        """Generate a Merkle inclusion proof for tx_index inside block_index."""
        return self.get_block(block_index).get_proof(tx_index)

    def get_proof_by_tx_id(self, block_index: int, tx_id: str) -> MerkleProof:
        """Generate a Merkle inclusion proof by tx_id inside block_index."""
        return self.get_block(block_index).get_proof_by_tx_id(tx_id)

    def verify_tx_inclusion(
        self,
        block_index: int,
        proof: MerkleProof,
        *,
        leaf_hash: str | None = None,
        check_pow: bool = True,
    ) -> bool:
        """Verify transaction inclusion against the referenced block's SPV header."""
        block = self.get_block(block_index)
        return verify_spv_inclusion(
            block.header,
            block.block_hash,
            proof,
            leaf_hash=leaf_hash,
            check_pow=check_pow,
        )

    def audit_chain(self, *, check_pow: bool = True) -> list[str]:
        """Audit every block and link, returning a list of violation messages."""
        errors: list[str] = []
        for idx, block in enumerate(self._blocks):
            errors.extend(self._check_block_rules(idx, block, check_pow=check_pow))
        return errors

    def assert_valid(self, *, check_pow: bool = True) -> None:
        """Raise IntegrityError if any block, link, timestamp, or PoW rule fails."""
        errors = self.audit_chain(check_pow=check_pow)
        if errors:
            raise IntegrityError(errors[0])

    def verify_chain(self, *, check_pow: bool = True) -> bool:
        """Return True if the entire chain passes all integrity and policy checks."""
        return not self.audit_chain(check_pow=check_pow)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the blockchain and policy metadata to a plain dictionary."""
        return {
            "version": self._version,
            "algo": self._algo,
            "chain_id": self._chain_id,
            "difficulty": self._difficulty,
            "blocks": [block.to_dict() for block in self._blocks],
        }

    @classmethod
    def from_dict(
        cls,
        data: dict[str, Any],
        *,
        verify: bool = True,
        check_pow: bool = True,
    ) -> Blockchain:
        """Deserialize and strictly validate a Blockchain dictionary (fail-closed by default)."""
        if not isinstance(data, dict):
            raise ValidationError("Blockchain data must be a dictionary.")
        keys = set(data.keys())
        if keys != _CHAIN_FIELDS:
            missing = sorted(_CHAIN_FIELDS - keys)
            extra = sorted(keys - _CHAIN_FIELDS)
            raise ValidationError(
                f"Invalid Blockchain fields (missing={missing}, extra={extra})."
            )
        raw_blocks = data["blocks"]
        if not isinstance(raw_blocks, list):
            raise ValidationError("Blockchain 'blocks' field must be a list.")
        blocks = tuple(Block.from_dict(item) for item in raw_blocks)
        chain = cls(
            chain_id=data["chain_id"],
            difficulty=data["difficulty"],
            algo=data["algo"],
            version=data["version"],
            blocks=blocks,
        )
        if verify:
            chain.assert_valid(check_pow=check_pow)
        return chain