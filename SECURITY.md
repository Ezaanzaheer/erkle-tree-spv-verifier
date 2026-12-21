# Security Policy

## Scope & Intended Use

This repository is an educational, security-hardened reference implementation of a SHA-256 Merkle Tree, SPV block headers, and fail-closed persistence. It is designed for cryptography coursework, security demonstrations, and verification audits - not as a production consensus network.

## Enforced Controls

- **Domain Separation:** Distinct `0x00` (leaf), `0x01` (internal node), and `0x02` (block header) prefixes prevent leaf/internal second-preimage confusion.
- **CVE-2012-2459 Mitigation:** Strict proof depth, index-bound left/right directions, odd-boundary duplication verification, and SPV `proof.leaf_count == header.tx_count` binding block cross-cardinality proof forgery.
- **Constant-Time Checks:** Digest comparisons use `hmac.compare_digest`.
- **Hardened I/O & Output Encoding:** All file writes/reads are anchored inside `data/`, reject traversal/symlinks/Windows reserved names/duplicate JSON keys/`NaN`/oversized payloads, use `fsync` + `os.replace`, and escape HTML report fields via `html.escape`.

## Reporting an Issue

If you identify a cryptographic, validation, or file-handling flaw in this project, please open a detailed issue with minimal reproduction steps.
