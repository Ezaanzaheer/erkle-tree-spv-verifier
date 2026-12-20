"""Immutable, strictly validated transaction model with canonical leaf hashing."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from src.constants import DEFAULT_HASH_ALGO, MAX_STRING_FIELD_LENGTH
from src.exceptions import ValidationError
from src.hashing import canonical_json_bytes, hash_leaf

_REQUIRED_FIELDS: frozenset[str] = frozenset({"tx_id", "sender", "recipient", "amount"})
_OPTIONAL_FIELDS: frozenset[str] = frozenset({"timestamp", "memo"})
_ALLOWED_FIELDS: frozenset[str] = _REQUIRED_FIELDS | _OPTIONAL_FIELDS


def _has_control_chars(value: str) -> bool:
    """Return True if the string contains ASCII control characters."""
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _validate_text(value: Any, field_name: str, *, allow_empty: bool = False) -> str:
    """Validate string type, length limit, whitespace boundaries, and control chars."""
    if not isinstance(value, str):
        raise ValidationError(f"{field_name} must be a string.")
    if len(value) > MAX_STRING_FIELD_LENGTH:
        raise ValidationError(
            f"{field_name} exceeds maximum length of {MAX_STRING_FIELD_LENGTH}."
        )
    if _has_control_chars(value):
        raise ValidationError(f"{field_name} must not contain control characters.")
    if not allow_empty and not value.strip():
        raise ValidationError(f"{field_name} must not be empty.")
    if value != value.strip():
        raise ValidationError(f"{field_name} must not have leading or trailing whitespace.")
    return value


def _validate_int_field(value: Any, field_name: str, *, min_value: int) -> int:
    """Validate strict integer bounds while rejecting booleans."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"{field_name} must be an integer.")
    if value < min_value:
        raise ValidationError(f"{field_name} must be at least {min_value}.")
    return value


@dataclass(frozen=True)
class Transaction:
    """Immutable transaction record serialized deterministically for Merkle leaves."""

    tx_id: str
    sender: str
    recipient: str
    amount: int
    timestamp: int = 0
    memo: str = ""

    def __post_init__(self) -> None:
        _validate_text(self.tx_id, "tx_id")
        _validate_text(self.sender, "sender")
        _validate_text(self.recipient, "recipient")
        _validate_int_field(self.amount, "amount", min_value=1)
        _validate_int_field(self.timestamp, "timestamp", min_value=0)
        _validate_text(self.memo, "memo", allow_empty=True)

    def to_dict(self) -> dict[str, Any]:
        """Convert the transaction into a plain dictionary matching the protocol schema."""
        return {
            "tx_id": self.tx_id,
            "sender": self.sender,
            "recipient": self.recipient,
            "amount": self.amount,
            "timestamp": self.timestamp,
            "memo": self.memo,
        }

    def canonical_bytes(self) -> bytes:
        """Serialize the transaction into deterministic canonical UTF-8 JSON bytes."""
        return canonical_json_bytes(self.to_dict())

    def compute_hash(self, algo: str = DEFAULT_HASH_ALGO) -> str:
        """Compute domain-separated leaf hash: SHA256(0x00 || canonical_json)."""
        return hash_leaf(self.canonical_bytes(), algo=algo)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Transaction:
        """Build and strictly validate a Transaction from a dictionary."""
        if not isinstance(data, dict):
            raise ValidationError("Transaction data must be a dictionary.")
        keys = set(data.keys())
        missing = _REQUIRED_FIELDS - keys
        if missing:
            raise ValidationError(f"Missing required transaction fields: {sorted(missing)}.")
        extra = keys - _ALLOWED_FIELDS
        if extra:
            raise ValidationError(f"Unexpected transaction fields: {sorted(extra)}.")
        return cls(
            tx_id=data["tx_id"],
            sender=data["sender"],
            recipient=data["recipient"],
            amount=data["amount"],
            timestamp=data.get("timestamp", 0),
            memo=data.get("memo", ""),
        )