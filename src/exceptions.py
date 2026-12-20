"""Custom exception hierarchy for Merkle Tree & Blockchain operations."""

from __future__ import annotations


class MerkleError(Exception):
    """Base exception for all project-related errors."""


class ValidationError(MerkleError):
    """Raised when input data, schema, or limits fail validation."""


class IntegrityError(MerkleError):
    """Raised when cryptographic hashes, chain links, or anchors fail verification."""


class ProofError(MerkleError):
    """Raised when Merkle proof generation or verification encounters invalid structure."""


class PersistenceError(MerkleError):
    """Raised when reading or writing files fails security or I/O checks."""