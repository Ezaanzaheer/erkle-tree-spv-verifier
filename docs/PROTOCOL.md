# Merkle Tree & SPV Blockchain Verifier — Protocol Specification (v1.0)

## 1. Hashing & Domain Separation

All digests use lowercase 64-character hexadecimal `SHA-256` output over raw bytes.
Three distinct single-byte prefixes prevent cross-type hash confusion (second-preimage attacks):

| Domain | Prefix Byte | Formula |
| --- | --- | --- |
| Leaf (`Transaction`) | `0x00` | `SHA256(0x00 \|\| canonical_json(tx))` |
| Internal node | `0x01` | `SHA256(0x01 \|\| raw_left_32B \|\| raw_right_32B)` |
| Block header | `0x02` | `SHA256(0x02 \|\| canonical_json(header))` |

## 2. Canonical Serialization

Objects are hashed as UTF-8 encoded JSON with:
- `sort_keys=True`
- `separators=(",", ":")`
- `ensure_ascii=False`
- `allow_nan=False`

Booleans are rejected where integers are expected, and floats are prohibited in transaction amounts.

## 3. DoS & Validation Limits

| Constant | Value | Purpose |
| --- | --- | --- |
| `PROTOCOL_VERSION` | `"1.0"` | Strict allowlist enforced on headers and proofs |
| `SUPPORTED_ALGOS` | `{"SHA-256"}` | Prevents algorithm downgrade |
| `MAX_TX_PER_BLOCK` | `10,000` | Bounds tree depth (`<= 14`) and memory use |
| `MAX_BLOCK_SIZE_BYTES` | `2 MB` | Rejects oversized serialized blocks |
| `MAX_FILE_SIZE_BYTES` | `5 MB` | Enforced before/during JSON and CSV persistence |
| `MAX_JSON_DEPTH` | `20` | Mitigates deeply nested JSON recursion DoS |
| `MAX_STRING_FIELD_LENGTH` | `256` | Bounds text inputs; rejects ASCII control chars |

## 4. Merkle Tree & Odd-Leaf Duplication (CVE-2012-2459)

Like Bitcoin's original Merkle tree, an odd node at the end of a level is duplicated and hashed with itself (`H(0x01 || last || last)`). Because this makes `[A, B, C]` and `[A, B, C, C]` produce the same root, the verifier mitigates cross-cardinality forgery by enforcing:

1. Exact proof depth: `len(steps) == (leaf_count - 1).bit_length()`.
2. Path direction binding: even index requires `"right"` sibling; odd index requires `"left"` sibling.
3. Odd-boundary duplicate check: when `cur_idx % 2 == 0` and `cur_idx == level_size - 1`, `sibling_hash` must equal the current node digest.
4. SPV header binding: `proof.leaf_count == header.tx_count`, matching `version` and `algo`, plus constant-time digest checks (`hmac.compare_digest`).

*(Note: Production transparency logs such as RFC 6962 avoid duplication altogether by promoting unpaired nodes unchanged.)*

## 5. Block Header, PoW & Chain Rules

- `prev_hash` of Block `0` must be `"0" * 64`; subsequent blocks must reference the exact prior `block_hash`.
- `timestamp` values must be non-negative integers and monotonically non-decreasing across blocks.
- `chain_id`, `version`, `algo`, and `difficulty` are enforced consistently across the chain.
- Proof-of-Work checks that the header hash starts with `"0" * difficulty` hex characters.
- `Blockchain.from_dict()` and `load_blockchain()` default to fail-closed validation (`verify=True, check_pow=True`).

## 6. Storage Security Model

- All JSON and CSV paths are anchored inside `data/` (`DEFAULT_DATA_DIR`).
- Rejects `..` traversal, absolute escapes, symlinks, null bytes, colons (Windows ADS), trailing dots/spaces, and Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`).
- JSON parsing rejects duplicate keys, `NaN`/`Infinity`, non-UTF-8 bytes, excessive depth, and files above `5 MB`.
- Writes are atomic via temporary file creation in the target directory, `flush()` + `os.fsync()`, and `os.replace()`.