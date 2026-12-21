# Threat Model & Scope

## Assets & Trust Boundaries
- Assets: Transaction payloads, Merkle roots, SPV block headers, persisted chain/proof files under `data/`.
- Trust boundary: CLI/menu inputs and JSON files on disk are untrusted; deserialization is fail-closed.

## Mitigated Threats
- Cross-type / second-preimage confusion via domain tags (`0x00` leaf, `0x01` internal, `0x02` header).
- Cross-chain header replay via `chain_id`, `version`, and `algo` inside `BlockHeader.compute_hash()`.
- Odd-leaf duplication (`CVE-2012-2459`) via `leaf_count` binding to `header.tx_count` and proof verification.
- Cross-block SPV proof replay via header/root anchoring.
- Path traversal, symlinks, duplicate JSON keys, `NaN`, unknown schema fields/versions, oversized files, and torn writes (`fsync` + `os.replace`).
- Resource exhaustion (DoS) bounds enforced from `src/constants.py`:
  - `MAX_FILE_SIZE_BYTES` = `5242880`
  - `MAX_BLOCK_SIZE_BYTES` = `2097152`
  - `MAX_TX_PER_BLOCK` = `10000`
  - `MAX_JSON_DEPTH` = `20`
  - `MAX_STRING_FIELD_LENGTH` = `256`

## Known Gaps & Limitations (Out of Scope for Zero-Dep Core)
- **No digital signatures / non-repudiation:** `sender` is currently unauthenticated string metadata. Planned future work: Ed25519 signatures over canonical transaction bytes (outside this zero-dependency core to avoid side-channel-prone custom crypto).
- **No account state / double-spend protection:** Transactions are verified for structural integrity and Merkle inclusion, not per-account balances or sequential sender nonces.
- **Full-rebuild / chain rewrite & anchor trust:** As demonstrated by `extended-demos`, PoW deters rewrites economically rather than cryptographically; a rebuilt chain passes local file-level audits unless checked against an external trusted anchor (pinned tip hash/checkpoint).
- **Consensus & networking:** Single-node verifier; no P2P discovery, fork choice, or reorg resolution.
