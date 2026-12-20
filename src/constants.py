"""Single source of truth for protocol constants, domain tags, and DoS limits."""

from __future__ import annotations

# Protocol & Algorithm Allowlist
PROTOCOL_VERSION: str = "1.0"
DEFAULT_HASH_ALGO: str = "SHA-256"
SUPPORTED_ALGOS: frozenset[str] = frozenset({"SHA-256"})
SUPPORTED_VERSIONS: frozenset[str] = frozenset({"1.0"})

# Domain Separation Prefixes (Raw Bytes)
LEAF_DOMAIN_PREFIX: bytes = b"\x00"
INTERNAL_DOMAIN_PREFIX: bytes = b"\x01"
HEADER_DOMAIN_PREFIX: bytes = b"\x02"

# Blockchain & Genesis Rules
GENESIS_PREV_HASH: str = "0" * 64
DEFAULT_CHAIN_ID: str = "merkle-edu-v1"
DEFAULT_POW_DIFFICULTY: int = 3  # Leading hex zeros for lightweight PoW

# Hashing & Validation Rules
HEX_HASH_LENGTH: int = 64

# DoS & Schema Limits (Enforced at load-time and creation-time)
MAX_TX_PER_BLOCK: int = 10_000
MAX_BLOCK_SIZE_BYTES: int = 2 * 1024 * 1024  # 2 MB
MAX_FILE_SIZE_BYTES: int = 5 * 1024 * 1024   # 5 MB
MAX_JSON_DEPTH: int = 20
MAX_STRING_FIELD_LENGTH: int = 256