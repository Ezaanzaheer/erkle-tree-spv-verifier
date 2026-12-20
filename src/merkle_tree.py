"""Immutable Merkle Tree builder, inclusion proofs, and strict verifier."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from src.constants import (
    DEFAULT_HASH_ALGO,
    MAX_TX_PER_BLOCK,
    PROTOCOL_VERSION,
    SUPPORTED_VERSIONS,
)
from src.exceptions import ProofError, ValidationError
from src.hashing import (
    constant_time_equal,
    hash_internal,
    validate_algo,
    validate_hex_hash,
)
from src.transaction import Transaction

_VALID_POSITIONS: frozenset[str] = frozenset({"left", "right"})
_MAX_PROOF_DEPTH: int = (MAX_TX_PER_BLOCK - 1).bit_length()
_STEP_FIELDS: frozenset[str] = frozenset({"sibling_hash", "position"})
_PROOF_FIELDS: frozenset[str] = frozenset(
    {"version", "algo", "leaf_index", "leaf_count", "leaf_hash", "root", "steps"}
)


def _validate_int_range(value: Any, field_name: str, *, min_value: int, max_value: int) -> int:
    """Validate strict integer bounds while rejecting booleans."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"{field_name} must be an integer.")
    if value < min_value or value > max_value:
        raise ValidationError(
            f"{field_name} must be between {min_value} and {max_value}."
        )
    return value


def _expected_depth(leaf_count: int) -> int:
    """Return exact Merkle tree depth for a positive leaf count."""
    return (leaf_count - 1).bit_length()


def _build_levels(leaf_hashes: tuple[str, ...], algo: str) -> tuple[tuple[str, ...], ...]:
    """Build Merkle levels bottom-up, duplicating the last node when a level is odd."""
    levels: list[tuple[str, ...]] = [leaf_hashes]
    current = leaf_hashes
    while len(current) > 1:
        next_level: list[str] = []
        length = len(current)
        for idx in range(0, length, 2):
            left = current[idx]
            right = current[idx + 1] if idx + 1 < length else left
            next_level.append(hash_internal(left, right, algo=algo))
        current = tuple(next_level)
        levels.append(current)
    return tuple(levels)


@dataclass(frozen=True)
class ProofStep:
    """Single sibling step along a Merkle inclusion path."""

    sibling_hash: str
    position: str  # "left" or "right" side of the sibling relative to current node

    def __post_init__(self) -> None:
        validate_hex_hash(self.sibling_hash, "sibling_hash")
        if not isinstance(self.position, str) or self.position not in _VALID_POSITIONS:
            raise ValidationError("position must be 'left' or 'right'.")

    def to_dict(self) -> dict[str, str]:
        """Serialize the step into a plain dictionary."""
        return {"sibling_hash": self.sibling_hash, "position": self.position}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ProofStep:
        """Build and strictly validate a ProofStep from a dictionary."""
        if not isinstance(data, dict):
            raise ValidationError("ProofStep data must be a dictionary.")
        keys = set(data.keys())
        if keys != _STEP_FIELDS:
            missing = sorted(_STEP_FIELDS - keys)
            extra = sorted(keys - _STEP_FIELDS)
            raise ValidationError(
                f"Invalid ProofStep fields (missing={missing}, extra={extra})."
            )
        return cls(sibling_hash=data["sibling_hash"], position=data["position"])


@dataclass(frozen=True)
class MerkleProof:
    """Self-contained, versioned Merkle inclusion proof bound to leaf index and count."""

    leaf_index: int
    leaf_count: int
    leaf_hash: str
    root: str
    steps: tuple[ProofStep, ...]
    version: str = PROTOCOL_VERSION
    algo: str = DEFAULT_HASH_ALGO

    def __post_init__(self) -> None:
        if not isinstance(self.version, str) or self.version not in SUPPORTED_VERSIONS:
            raise ValidationError(f"Unsupported protocol version: {self.version!r}.")
        validate_algo(self.algo)
        _validate_int_range(self.leaf_count, "leaf_count", min_value=1, max_value=MAX_TX_PER_BLOCK)
        _validate_int_range(self.leaf_index, "leaf_index", min_value=0, max_value=self.leaf_count - 1)
        validate_hex_hash(self.leaf_hash, "leaf_hash")
        validate_hex_hash(self.root, "root")
        if not isinstance(self.steps, tuple) or not all(isinstance(s, ProofStep) for s in self.steps):
            raise ValidationError("steps must be a tuple of ProofStep instances.")
        if len(self.steps) > _MAX_PROOF_DEPTH:
            raise ValidationError(f"Proof exceeds maximum depth of {_MAX_PROOF_DEPTH}.")

    def to_dict(self) -> dict[str, Any]:
        """Serialize the proof into a JSON-compatible dictionary."""
        return {
            "version": self.version,
            "algo": self.algo,
            "leaf_index": self.leaf_index,
            "leaf_count": self.leaf_count,
            "leaf_hash": self.leaf_hash,
            "root": self.root,
            "steps": [step.to_dict() for step in self.steps],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> MerkleProof:
        """Build and strictly validate a MerkleProof from a dictionary."""
        if not isinstance(data, dict):
            raise ValidationError("MerkleProof data must be a dictionary.")
        keys = set(data.keys())
        if keys != _PROOF_FIELDS:
            missing = sorted(_PROOF_FIELDS - keys)
            extra = sorted(keys - _PROOF_FIELDS)
            raise ValidationError(
                f"Invalid MerkleProof fields (missing={missing}, extra={extra})."
            )
        raw_steps = data["steps"]
        if not isinstance(raw_steps, list):
            raise ValidationError("Proof 'steps' field must be a list.")
        if len(raw_steps) > _MAX_PROOF_DEPTH:
            raise ValidationError(f"Proof exceeds maximum depth of {_MAX_PROOF_DEPTH}.")
        steps = tuple(ProofStep.from_dict(item) for item in raw_steps)
        return cls(
            leaf_index=data["leaf_index"],
            leaf_count=data["leaf_count"],
            leaf_hash=data["leaf_hash"],
            root=data["root"],
            steps=steps,
            version=data["version"],
            algo=data["algo"],
        )


def compute_root_from_proof(proof: MerkleProof, *, leaf_hash: str | None = None) -> str:
    """Recompute the Merkle root strictly, enforcing depth, path side, and odd-boundary rules."""
    if not isinstance(proof, MerkleProof):
        raise ProofError("proof must be a MerkleProof instance.")
    expected_depth = _expected_depth(proof.leaf_count)
    if len(proof.steps) != expected_depth:
        raise ProofError(
            f"Invalid proof depth: expected {expected_depth}, got {len(proof.steps)}."
        )

    if leaf_hash is not None:
        validate_hex_hash(leaf_hash, "leaf_hash")
        if not constant_time_equal(leaf_hash, proof.leaf_hash):
            raise ProofError("Supplied leaf_hash does not match proof.leaf_hash.")
        current_hash = leaf_hash
    else:
        current_hash = proof.leaf_hash

    cur_idx = proof.leaf_index
    level_size = proof.leaf_count

    for step in proof.steps:
        if cur_idx % 2 == 0:
            if step.position != "right":
                raise ProofError("Proof direction mismatch: even index requires 'right' sibling.")
            if cur_idx == level_size - 1 and not constant_time_equal(
                step.sibling_hash, current_hash
            ):
                raise ProofError(
                    "Odd-boundary node must pair with its own duplicate hash."
                )
            current_hash = hash_internal(current_hash, step.sibling_hash, algo=proof.algo)
        else:
            if step.position != "left":
                raise ProofError("Proof direction mismatch: odd index requires 'left' sibling.")
            current_hash = hash_internal(step.sibling_hash, current_hash, algo=proof.algo)

        cur_idx //= 2
        level_size = (level_size + 1) // 2

    if level_size != 1 or cur_idx != 0:
        raise ProofError("Proof traversal did not terminate at the root node.")
    return current_hash


def verify_proof(
    proof: MerkleProof,
    expected_root: str,
    *,
    leaf_hash: str | None = None,
) -> bool:
    """Verify a Merkle inclusion proof against expected_root in constant time.

    Raises ValidationError if expected_root or an explicitly supplied leaf_hash
    has an invalid format. Returns False on root mismatches or proof-structure tampering.
    """
    validate_hex_hash(expected_root, "expected_root")
    if leaf_hash is not None:
        validate_hex_hash(leaf_hash, "leaf_hash")
    try:
        computed = compute_root_from_proof(proof, leaf_hash=leaf_hash)
    except ProofError:
        return False
    return constant_time_equal(computed, proof.root) and constant_time_equal(
        computed, expected_root
    )


class MerkleTree:
    """Immutable binary Merkle Tree with domain-separated SHA-256 hashing."""

    def __init__(
        self,
        transactions: Sequence[Transaction],
        algo: str = DEFAULT_HASH_ALGO,
    ) -> None:
        validate_algo(algo)
        if isinstance(transactions, (str, bytes)) or not isinstance(transactions, Sequence):
            raise ValidationError("transactions must be a sequence of Transaction instances.")
        if not transactions:
            raise ValidationError("Cannot build a Merkle Tree from an empty sequence.")
        if len(transactions) > MAX_TX_PER_BLOCK:
            raise ValidationError(
                f"Transaction count {len(transactions)} exceeds limit of {MAX_TX_PER_BLOCK}."
            )
        if not all(isinstance(tx, Transaction) for tx in transactions):
            raise ValidationError("All items in transactions must be Transaction instances.")

        leaf_hashes = tuple(tx.compute_hash(algo=algo) for tx in transactions)
        self._algo: str = algo
        self._tx_ids: tuple[str, ...] | None = tuple(tx.tx_id for tx in transactions)
        self._levels: tuple[tuple[str, ...], ...] = _build_levels(leaf_hashes, algo)

    @classmethod
    def from_leaf_hashes(
        cls,
        leaf_hashes: Sequence[str],
        algo: str = DEFAULT_HASH_ALGO,
    ) -> MerkleTree:
        """Build a MerkleTree directly from validated hex leaf hashes (for demos/benchmarks)."""
        validate_algo(algo)
        if isinstance(leaf_hashes, (str, bytes)) or not isinstance(leaf_hashes, Sequence):
            raise ValidationError("leaf_hashes must be a sequence of hex hash strings.")
        if not leaf_hashes:
            raise ValidationError("Cannot build a Merkle Tree from an empty sequence.")
        if len(leaf_hashes) > MAX_TX_PER_BLOCK:
            raise ValidationError(
                f"Leaf count {len(leaf_hashes)} exceeds limit of {MAX_TX_PER_BLOCK}."
            )
        validated = tuple(validate_hex_hash(h, f"leaf_hashes[{i}]") for i, h in enumerate(leaf_hashes))
        instance = cls.__new__(cls)
        instance._algo = algo
        instance._tx_ids = None
        instance._levels = _build_levels(validated, algo)
        return instance

    @property
    def algo(self) -> str:
        """Return the hashing algorithm used by this tree."""
        return self._algo

    @property
    def leaves(self) -> tuple[str, ...]:
        """Return the immutable tuple of leaf digests."""
        return self._levels[0]

    @property
    def leaf_count(self) -> int:
        """Return the number of leaves in the tree."""
        return len(self._levels[0])

    @property
    def depth(self) -> int:
        """Return the number of hashing levels from leaves to root."""
        return len(self._levels) - 1

    @property
    def levels(self) -> tuple[tuple[str, ...], ...]:
        """Return all tree levels from leaves (index 0) to root (index -1)."""
        return self._levels

    @property
    def root(self) -> str:
        """Return the Merkle root hex digest."""
        return self._levels[-1][0]

    def get_proof(self, leaf_index: int) -> MerkleProof:
        """Generate a Merkle inclusion proof for the leaf at leaf_index."""
        if isinstance(leaf_index, bool) or not isinstance(leaf_index, int):
            raise ValidationError("leaf_index must be an integer.")
        if leaf_index < 0 or leaf_index >= self.leaf_count:
            raise ProofError(
                f"leaf_index {leaf_index} out of bounds for tree with {self.leaf_count} leaves."
            )
        steps: list[ProofStep] = []
        cur_idx = leaf_index
        for level in self._levels[:-1]:
            if cur_idx % 2 == 0:
                sibling_idx = cur_idx + 1 if cur_idx + 1 < len(level) else cur_idx
                steps.append(ProofStep(sibling_hash=level[sibling_idx], position="right"))
            else:
                steps.append(ProofStep(sibling_hash=level[cur_idx - 1], position="left"))
            cur_idx //= 2

        return MerkleProof(
            leaf_index=leaf_index,
            leaf_count=self.leaf_count,
            leaf_hash=self._levels[0][leaf_index],
            root=self.root,
            steps=tuple(steps),
            version=PROTOCOL_VERSION,
            algo=self._algo,
        )

    def get_proof_by_tx_id(self, tx_id: str) -> MerkleProof:
        """Generate an inclusion proof by transaction ID (requires Transaction input)."""
        if self._tx_ids is None:
            raise ProofError("tx_id lookup is unavailable for trees built from raw leaf hashes.")
        if not isinstance(tx_id, str) or not tx_id:
            raise ValidationError("tx_id must be a non-empty string.")
        matches = [idx for idx, current_id in enumerate(self._tx_ids) if current_id == tx_id]
        if not matches:
            raise ProofError(f"Transaction ID {tx_id!r} not found in Merkle Tree.")
        if len(matches) > 1:
            raise ProofError(f"Duplicate transaction ID {tx_id!r}; use get_proof(index) instead.")
        return self.get_proof(matches[0])