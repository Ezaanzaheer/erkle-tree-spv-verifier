# Threat Model & Scope

## Assets & Trust Boundaries
- Assets: Transaction payloads, Merkle roots, SPV block headers, persisted chain/proof files under `data/`.
- Trust boundary: CLI/menu inputs and JSON files on disk are untrusted; deserialization is fail-closed.

## Mitigated Threats
- Cross-type / second-preimage confusion via domain tags (`0x00`, `0x01`, `0x02`).
- Odd-leaf duplication (`CVE-2012-2459`) via `leaf_count` binding and proof verification.
- Cross-block SPV proof replay via header/root anchoring.
- Path traversal, symlinks, duplicate JSON keys, `NaN`, oversized files, and torn writes (`fsync` + `os.replace`).

## Known Gaps & Limitations (Out of Scope for Zero-Dep Core)
- **No digital signatures / non-repudiation:** `sender` is currently unauthenticated string metadata; HMAC-SHA256 is intentionally avoided as a substitute because shared keys do not prove authorship. Planned upgrade: Ed25519 over canonical tx bytes.
- **Full-rebuild / chain rewrite:** PoW deters rewrites economically, not cryptographically; higher difficulty increases rebuild cost.
- **Consensus & networking:** Single-node verifier; no P2P, fork-choice, or reorg resolution.
