"""Cryptographic hashing, domain separation, and canonical JSON utilities."""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any

from src.constants import (
    DEFAULT_HASH_ALGO,
    HEADER_DOMAIN_PREFIX,
    HEX_HASH_LENGTH,
    INTERNAL_DOMAIN_PREFIX,
    LEAF_DOMAIN_PREFIX,
    MAX_JSON_DEPTH,
    SUPPORTED_ALGOS,
)
from src.exceptions import ValidationError

_LOWER_HEX_CHARS: frozenset[str] = frozenset("0123456789abcdef")


def validate_algo(algo: str = DEFAULT_HASH_ALGO) -> str:
    """Validate that the hashing algorithm is in the protocol allowlist."""
    if not isinstance(algo, str) or algo not in SUPPORTED_ALGOS:
        raise ValidationError(f"Unsupported hashing algorithm: {algo!r}.")
    return algo


def validate_hex_hash(value: str, field_name: str = "hash") -> str:
    """Validate a lowercase hexadecimal digest of exact protocol length."""
    if not isinstance(value, str):
        raise ValidationError(f"{field_name} must be a string.")
    if len(value) != HEX_HASH_LENGTH or not all(ch in _LOWER_HEX_CHARS for ch in value):
        raise ValidationError(
            f"{field_name} must be a {HEX_HASH_LENGTH}-character lowercase hex string."
        )
    return value


def _check_json_depth(obj: Any, current_depth: int = 0) -> None:
    """Reject excessively nested structures to mitigate DoS during serialization."""
    if current_depth > MAX_JSON_DEPTH:
        raise ValidationError(f"JSON nesting depth exceeds limit of {MAX_JSON_DEPTH}.")
    if isinstance(obj, dict):
        for key, value in obj.items():
            if not isinstance(key, str):
                raise ValidationError("JSON object keys must be strings.")
            _check_json_depth(value, current_depth + 1)
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            _check_json_depth(item, current_depth + 1)


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize data deterministically into UTF-8 canonical JSON bytes."""
    _check_json_depth(obj)
    try:
        serialized = json.dumps(
            obj,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise ValidationError(f"Data cannot be canonically serialized to JSON: {exc}") from exc
    return serialized.encode("utf-8")


def sha256_bytes(data: bytes, algo: str = DEFAULT_HASH_ALGO) -> str:
    """Compute SHA-256 hex digest over raw bytes."""
    validate_algo(algo)
    if not isinstance(data, bytes):
        raise ValidationError("Input data for hashing must be raw bytes.")
    return hashlib.sha256(data).hexdigest()


def hash_leaf(payload: bytes, algo: str = DEFAULT_HASH_ALGO) -> str:
    """Compute domain-separated leaf hash: SHA256(0x00 || payload)."""
    if not isinstance(payload, bytes):
        raise ValidationError("Leaf payload must be raw bytes.")
    return sha256_bytes(LEAF_DOMAIN_PREFIX + payload, algo=algo)


def hash_internal(left_hex: str, right_hex: str, algo: str = DEFAULT_HASH_ALGO) -> str:
    """Compute domain-separated internal node hash: SHA256(0x01 || left || right)."""
    validate_hex_hash(left_hex, "left_hash")
    validate_hex_hash(right_hex, "right_hash")
    combined = INTERNAL_DOMAIN_PREFIX + bytes.fromhex(left_hex) + bytes.fromhex(right_hex)
    return sha256_bytes(combined, algo=algo)


def hash_header(payload: bytes, algo: str = DEFAULT_HASH_ALGO) -> str:
    """Compute domain-separated block header hash: SHA256(0x02 || payload)."""
    if not isinstance(payload, bytes):
        raise ValidationError("Header payload must be raw bytes.")
    return sha256_bytes(HEADER_DOMAIN_PREFIX + payload, algo=algo)


def constant_time_equal(first: str, second: str) -> bool:
    """Compare two strings in constant time to reduce timing side-channel leakage."""
    if not isinstance(first, str) or not isinstance(second, str):
        return False
    return hmac.compare_digest(first.encode("utf-8"), second.encode("utf-8"))