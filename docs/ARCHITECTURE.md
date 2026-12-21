# System Architecture

## End-to-End Data Flow

```text
Transaction (canonical JSON)
  -> leaf hash: SHA-256(0x00 || canonical_json)
  -> MerkleTree internal nodes: SHA-256(0x01 || left || right)   [odd leaf duplicated]
  -> SPV BlockHeader: SHA-256(0x02 || canonical_json)
       fields: version, algo, chain_id, index, prev_hash,
               merkle_root, timestamp, nonce, difficulty, tx_count
  -> Blockchain (PoW + prev_hash linking + monotonic timestamp check)
  -> Hardened JSON/PDF/HTML artifacts under data/ (fsync + atomic os.replace)
```

## Module Responsibilities

| Module | Responsibility |
| --- | --- |
| `main.py` | Default startup launches web console (`127.0.0.1:8080`); CLI subcommands include `menu`, `demo`, `verify`, `extended-demos`, `benchmark`, `report`. |
| `src/constants.py` | Protocol version, domain tags (`0x00`, `0x01`, `0x02`), default `chain_id`, and DoS limits. |
| `src/hashing.py` | Canonical JSON, strict validation, domain-separated hashing, and `hmac.compare_digest`. |
| `src/transaction.py` | Immutable `Transaction` model and `0x00` leaf hashing. |
| `src/merkle_tree.py` | Merkle tree (trailing odd-leaf duplication), `ProofStep`, `MerkleProof`, and proof verifier. |
| `src/block.py` & `src/blockchain.py` | `0x02` `BlockHeader`, PoW `Block.mine()`, `verify_spv_inclusion()`, and `audit_chain()`. |
| `src/storage.py` | Safe `data/` path anchoring, traversal/symlink/duplicate-key/`NaN` guards, and atomic writes. |
| `src/bundle.py` & `src/forensics.py` | Portable SHA-256 SPV audit bundles and tamper diff forensics. |
| `src/security_demos.py` | Core attack demos, 5 extended negative checks, and real `Block.mine()` full-rebuild + anchor demo. |
| `src/pdf_export.py` & `src/reporting.py` | Zero-dependency PDF 1.4 audit generator and escaped offline HTML audit report. |
| `src/web_console.py` | Hardened localhost web console (entry form, live tamper/SPV proof, PDF download, `400`/`413` guards, CSP). |
| `src/menu.py`, `src/visualizer.py`, `src/benchmarks.py` | Interactive CLI menu `[0-8]`, ASCII tree renderer (`odd->dup`), and scaling benchmarks. |

## Trust Boundaries & Out-of-Scope Limits

- **Untrusted inputs:** CLI flags, JSON files under `data/`, and HTTP POST bodies (`MAX_BODY_BYTES = 64 KiB`) are validated fail-closed.
- **CVE-2012-2459:** Trailing odd leaves are duplicated; `verify_spv_inclusion()` binds `proof.leaf_count == header.tx_count`.
- **Full-rebuild limit:** PoW raises rewrite cost economically; catching a full rewrite requires an external trusted anchor.
- **Future work:** Ed25519 signatures, per-account nonce/balance double-spend checks, and P2P consensus.
