[![Unit Tests](https://img.shields.io/badge/tests-41%20passing-brightgreen)](#cross-platform-verification)

# Merkle Tree & SPV Blockchain Verifier

A zero-dependency, security-hardened Python implementation of a domain-separated SHA-256 Merkle Tree, Simplified Payment Verification (SPV) block headers, lightweight Proof-of-Work blockchain auditing, terminal tree visualization, live attack simulations, scaling benchmarks, and offline HTML audit reporting.

## Key Security Properties

- **Domain-Separated SHA-256 Hashing:** Prefixes raw bytes with `0x00` (leaf), `0x01` (internal node), and `0x02` (block header) to prevent leaf/internal second-preimage confusion.
- **Strict Inclusion Proof Verification:** Enforces exact tree depth, index-bound left/right directions, odd-boundary duplicate verification, constant-time comparisons (`hmac.compare_digest`), and SPV `leaf_count == header.tx_count` binding (mitigating **CVE-2012-2459**).
- **Fail-Closed Chain Auditing:** Validates genesis anchor, block hash links, monotonic timestamps, policy consistency (`chain_id`, `version`, `algo`, `difficulty`), and PoW targets on load.
- **Hardened Atomic Persistence & Reports:** Anchors all JSON/CSV/HTML operations inside `data/`, blocks path traversal (`..`), symlinks, Windows reserved device names, alternate data streams, duplicate JSON keys, `NaN`/`Infinity`, oversized files (`5 MB`), and deep JSON nesting (`> 20`), using `fsync` + `os.replace` and strict HTML escaping.

Full wire-format and threat-model details are documented in [`docs/PROTOCOL.md`](docs/PROTOCOL.md) and [`SECURITY.md`](SECURITY.md).

## Quick Start

*(On Windows with the Python launcher, replace `python` with `py`.)*

~~~bash
py main.py demo
py main.py verify --chain demo_chain.json --proof demo_proof.json --block-index 0
py main.py visualize --chain demo_chain.json --block-index 0
py main.py tamper-demo
py main.py security-demos
py main.py benchmark
py main.py report
py -m unittest discover -s tests -v
~~~

## Sample Benchmark Results

| Leaves | Tree Depth | Proof Bytes | Full Leaves Bytes | Bandwidth Saved |
| ---: | ---: | ---: | ---: | ---: |
| 16 | 4 | 639 | 1,073 | 40.45% |
| 64 | 6 | 846 | 4,289 | 80.28% |
| 256 | 8 | 1,054 | 17,153 | 93.86% |
| 1,024 | 10 | 1,261 | 68,609 | 98.16% |
| 4,096 | 12 | 1,468 | 274,433 | 99.47% |

## Benchmark Formula & Methodology
- **Bandwidth savings:** `Saved(%) = 100 * (1 - proof_bytes / all_leaves_bytes)`
- Note: single-pass CLI benchmarks can show run-to-run jitter; for formal comparisons use warm-up + repeated medians with OS/Python metadata.

## Known Limitations & Scope
- **No digital signatures / non-repudiation:** `sender` is currently an unauthenticated string (HMAC-SHA256 is intentionally excluded as a substitute). Planned upgrade: Ed25519 over canonical `0x00` transaction bytes.
- **Chain rewrite economics:** PoW raises rebuild cost with difficulty (`difficulty=2` vs `3+`) and triggers a `prev_hash` cascade across downstream blocks.
- **Single-node verifier:** No P2P networking, consensus, or fork/reorg resolution.

## Cross-Platform Commands
- **Windows (PowerShell):** `py main.py` and `py -m unittest discover -s tests -v` (artifacts under `data\...`)
- **Linux / VM:** `python3 main.py` and `python3 -m unittest discover -s tests -v` (artifacts under `data/...`)

## Pro Features & Security Console

* **Live Local Web Security Console:** Zero-dependency browser dashboard ([http://127.0.0.1:8080](http://127.0.0.1:8080)) for real-time SPV bundle verification and +1 tamper forensics: py -m src.web_console
* **Forensics Tamper Diff:** Traces exact Merkle root divergence and blast radius on transaction mutation: py -m src.forensics
* **Portable SPV Audit Bundles (src/bundle.py):** Self-contained SHA-256 verifiable JSON proof bundles (spv-audit-bundle/v1).
* **Known-Answer Test Vectors (tests/vectors.json):** Deterministic SHA-256 Merkle root and leaf verification (run `py -m unittest discover -s tests -v` for current count).
* **Automated CI:** GitHub Actions (.github/workflows/ci.yml) runs the full unittest suite and forensics smoke check on every push to main.

## Exit Codes & Demo Semantics

* `verify`: returns `0` when chain/proof audit passes, and `1` when integrity fails or input is invalid.
* `tamper-demo`: returns `0` when the simulated `+1` tamper attack is reproduced and caught by audit and SPV checks.
* `extended-demos`: returns `0` when all 5 negative security checks pass, the rebuilt chain passes local/disk PoW audit, and the external trusted anchor catches the rewrite.
* `security-demos` / `benchmark` / `report` / `visualize`: return `0` on success, `1` on error.

## Scope & Limitations

* **Threat Model:** See `docs/THREAT_MODEL.md` for mitigated threats, DoS bounds, anchor trust assumptions, and out-of-scope gaps.
* **Future Work:** Ed25519 transaction signatures (address binding), per-account nonce/balance double-spend checks, and multi-node P2P consensus are intentionally outside this zero-dependency Merkle/SPV core.
* **Cross-Platform Verification:** Automated CI runs on GitHub Actions (`ubuntu-latest`) on pushes to `main`. Local Linux/VM command: `python3 -m unittest discover -s tests -v`.

## Web Console Default Startup & PDF Export

- `py main.py` launches the hardened localhost Web Security Console (`http://127.0.0.1:8080`) with a live transaction entry form, tamper simulation, SPV proof verification, and pure-Python PDF 1.4 audit export (`src/pdf_export.py`).
- `py main.py menu` opens the classic interactive terminal menu `[0-8]`.
- `py main.py web --port 8081 --no-browser` starts the console on a custom port without opening a browser.

## Screenshots

- CLI menu `[1]`-`[9]` & `00` exit: `docs/screenshots/cli-menu.png`
- Web console (`127.0.0.1:8080`): `docs/screenshots/web-console.png`
- Audit PDF export (`data/audit_report.pdf`): `docs/screenshots/audit-pdf.png`
