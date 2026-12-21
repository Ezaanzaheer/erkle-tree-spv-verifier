"""Command-line interface for the Merkle Tree & SPV Blockchain Verifier."""

from __future__ import annotations

import argparse
import sys
import time
from collections.abc import Sequence
from dataclasses import replace

from src.benchmarks import (
    DEFAULT_BENCHMARK_SIZES,
    export_benchmarks_csv,
    run_benchmarks,
)
from src.block import verify_spv_inclusion
from src.blockchain import Blockchain
from src.constants import MAX_TX_PER_BLOCK, PROTOCOL_VERSION
from src.exceptions import MerkleError, ValidationError
from src.menu import run_interactive_menu
from src.web_console import main as run_web_console
from src.merkle_tree import MerkleTree
from src.reporting import export_html_report, generate_html_report
from src.security_demos import (
    DEMO_TIMESTAMP,
    run_all_security_demos,
    run_extended_security_checks,
    run_full_rebuild_demo,
)
from src.storage import (
    DEFAULT_DATA_DIR,
    load_blockchain,
    load_proof,
    save_blockchain,
    save_proof,
)
from src.transaction import Transaction
from src.visualizer import MAX_VISUALIZE_LEAVES, render_merkle_tree


def _parse_sizes(raw: str) -> tuple[int, ...]:
    """Parse comma-separated positive integers for benchmark leaf counts."""
    parts = [part.strip() for part in raw.split(",")]
    if not parts or any(not part for part in parts):
        raise ValidationError("Invalid --sizes list; expected comma-separated integers.")
    values: list[int] = []
    for part in parts:
        try:
            n = int(part)
        except ValueError as exc:
            raise ValidationError(f"Invalid integer in --sizes: {part!r}.") from exc
        if n < 1 or n > MAX_TX_PER_BLOCK:
            raise ValidationError(f"Benchmark size {n} must be between 1 and {MAX_TX_PER_BLOCK}.")
        values.append(n)
    return tuple(values)


def _build_sample_chain(difficulty: int, tx_count: int) -> Blockchain:
    """Mine a fresh 2-block sample chain in memory."""
    base_ts = DEMO_TIMESTAMP
    txs_b0 = [
        Transaction(
            tx_id=f"tx-{i}",
            sender=f"user-{i % 4}",
            recipient=f"user-{(i + 1) % 4}",
            amount=(i + 1) * 25,
            timestamp=base_ts + i,
            memo=f"demo-b0-{i}",
        )
        for i in range(tx_count)
    ]
    txs_b1 = [
        Transaction(
            tx_id="tx-b1-0",
            sender="alice",
            recipient="bob",
            amount=150,
            timestamp=base_ts + tx_count + 1,
            memo="settlement-1",
        ),
        Transaction(
            tx_id="tx-b1-1",
            sender="bob",
            recipient="carol",
            amount=75,
            timestamp=base_ts + tx_count + 2,
            memo="settlement-2",
        ),
    ]
    chain = Blockchain(difficulty=difficulty)
    chain.add_block(txs_b0, timestamp=base_ts)
    chain.add_block(txs_b1, timestamp=base_ts + tx_count + 1)
    return chain


def _cmd_demo(args: argparse.Namespace) -> int:
    """Mine a 2-block sample chain, generate an SPV proof, and verify it."""
    if not (0 <= args.difficulty <= 5):
        raise ValidationError("--difficulty must be between 0 and 5 for interactive demos.")
    if not (1 <= args.tx_count <= MAX_TX_PER_BLOCK):
        raise ValidationError(f"--tx-count must be between 1 and {MAX_TX_PER_BLOCK}.")

    chain = _build_sample_chain(args.difficulty, args.tx_count)
    b0 = chain.get_block(0)
    b1 = chain.get_block(1)

    target_idx = args.tx_count // 2
    proof = chain.get_proof(0, target_idx)
    spv_ok = chain.verify_tx_inclusion(0, proof, leaf_hash=b0.transactions[target_idx].compute_hash())

    print(f"Merkle Tree Verifier Demo (protocol v{PROTOCOL_VERSION})")
    print(f"  Chain height : {chain.height} (difficulty={chain.difficulty})")
    print(f"  Block 0 root : {b0.header.merkle_root}")
    print(f"  Block 0 hash : {b0.block_hash} (nonce={b0.header.nonce})")
    print(f"  Block 1 hash : {b1.block_hash} (nonce={b1.header.nonce})")
    print(f"  Proof target : block=0, tx_index={target_idx}, steps={len(proof.steps)}")
    print(f"  SPV check    : {'PASS' if spv_ok else 'FAIL'}")

    if not args.no_save:
        chain_path = save_blockchain(chain, args.save_chain, base_dir=DEFAULT_DATA_DIR)
        proof_path = save_proof(proof, args.save_proof, base_dir=DEFAULT_DATA_DIR)
        print(f"  Saved chain  : {chain_path.relative_to(DEFAULT_DATA_DIR.parent)}")
        print(f"  Saved proof  : {proof_path.relative_to(DEFAULT_DATA_DIR.parent)}")

    return 0 if spv_ok else 1


def _cmd_verify(args: argparse.Namespace) -> int:
    """Load and audit a persisted blockchain JSON file and optional SPV proof."""
    check_pow = not args.no_pow
    chain = load_blockchain(
        args.chain,
        base_dir=DEFAULT_DATA_DIR,
        verify=False,
        check_pow=check_pow,
    )
    errors = chain.audit_chain(check_pow=check_pow)
    if errors:
        print(f"Chain audit: FAIL ({len(errors)} issue(s))")
        for err in errors:
            print(f"  - {err}")
        return 1

    print(
        f"Chain audit: PASS (height={chain.height}, chain_id={chain.chain_id}, check_pow={check_pow})"
    )

    if args.proof:
        proof = load_proof(args.proof, base_dir=DEFAULT_DATA_DIR)
        ok = chain.verify_tx_inclusion(args.block_index, proof, check_pow=check_pow)
        print(
            f"SPV proof check (block={args.block_index}, leaf_index={proof.leaf_index}): "
            f"{'PASS' if ok else 'FAIL'}"
        )
        return 0 if ok else 1

    return 0


def _cmd_visualize(args: argparse.Namespace) -> int:
    """Render an ASCII Merkle Tree and highlight an SPV inclusion proof path."""
    if args.chain:
        chain = load_blockchain(
            args.chain,
            base_dir=DEFAULT_DATA_DIR,
            verify=False,
            check_pow=False,
        )
        block = chain.get_block(args.block_index)
        tree = block.build_tree()
        labels = [tx.tx_id for tx in block.transactions]
    else:
        if not (1 <= args.tx_count <= MAX_VISUALIZE_LEAVES):
            raise ValidationError(
                f"--tx-count must be between 1 and {MAX_VISUALIZE_LEAVES} for visualization."
            )
        base_ts = DEMO_TIMESTAMP
        txs = [
            Transaction(f"tx-{i}", f"user-{i % 3}", f"user-{(i + 1) % 3}", (i + 1) * 10, timestamp=base_ts + i)
            for i in range(args.tx_count)
        ]
        tree = MerkleTree(txs)
        labels = [tx.tx_id for tx in txs]

    target_idx = tree.leaf_count // 2 if args.tx_index is None else args.tx_index
    proof = tree.get_proof(target_idx)
    print(render_merkle_tree(tree, proof=proof, labels=labels))
    return 0


def _cmd_tamper_demo(args: argparse.Namespace) -> int:
    """Demonstrate in-memory +1 amount tampering and immediate cryptographic detection."""
    if not (0 <= args.difficulty <= 5):
        raise ValidationError("--difficulty must be between 0 and 5.")

    check_pow = not args.no_pow
    if args.chain:
        chain = load_blockchain(
            args.chain,
            base_dir=DEFAULT_DATA_DIR,
            verify=True,
            check_pow=check_pow,
        )
    else:
        chain = _build_sample_chain(args.difficulty, tx_count=4)

    block0 = chain.get_block(0)
    orig_tx = block0.transactions[0]
    orig_proof = block0.get_proof(0)

    tampered_tx = replace(orig_tx, amount=orig_tx.amount + 1)
    tampered_txs = (tampered_tx, *block0.transactions[1:])
    tampered_block0 = replace(block0, transactions=tampered_txs)
    tampered_root = MerkleTree(tampered_txs, algo=block0.header.algo).root
    tampered_chain = Blockchain(
        chain_id=chain.chain_id,
        difficulty=chain.difficulty,
        algo=chain.algo,
        version=chain.version,
        blocks=(tampered_block0, *chain.blocks[1:]),
    )

    errors = tampered_chain.audit_chain(check_pow=check_pow)
    spv_ok = verify_spv_inclusion(
        block0.header,
        block0.block_hash,
        orig_proof,
        leaf_hash=tampered_tx.compute_hash(),
        check_pow=check_pow,
    )

    print("Live Tampering Attack Demo (in-memory, saved files untouched)")
    print(f"  Target tx      : {orig_tx.tx_id} ({orig_tx.sender} -> {orig_tx.recipient})")
    print(f"  Amount altered : {orig_tx.amount} -> {tampered_tx.amount} (+1 unit)")
    print(f"  Original leaf  : {orig_tx.compute_hash()[:24]}...")
    print(f"  Tampered leaf  : {tampered_tx.compute_hash()[:24]}...")
    print(f"  Header root    : {block0.header.merkle_root[:24]}...")
    print(f"  Recomputed root: {tampered_root[:24]}...")
    print(f"  Chain audit    : {'FAIL (TAMPER CAUGHT)' if errors else 'PASS (MISSED)'}")
    for err in errors:
        print(f"    - {err}")
    print(f"  SPV proof check: {'FAIL (TAMPER CAUGHT)' if not spv_ok else 'PASS (MISSED)'}")

    return 0 if (bool(errors) and not spv_ok) else 1


def _cmd_security_demos(_args: argparse.Namespace) -> int:
    """Run all educational security attack simulations."""
    results = run_all_security_demos()
    print(f"Security Demos ({len(results)} scenarios)")
    all_ok = True
    for result in results:
        status = "PASS" if (result.vulnerability_reproduced and result.hardened_blocked) else "FAIL"
        if status == "FAIL":
            all_ok = False
        print(
            f"  [{status}] {result.name}: "
            f"vuln_reproduced={result.vulnerability_reproduced}, "
            f"hardened_blocked={result.hardened_blocked}"
        )
        print(f"         {result.summary}")
    return 0 if all_ok else 1


def _cmd_extended_demos(_args: argparse.Namespace) -> int:
    """Run extended negative security checks and a real full-rebuild attack demo."""
    checks = run_extended_security_checks()
    print(f"Extended Security Checks ({len(checks)} cases)")
    checks_ok = True
    for item in checks:
        status = "PASS" if item["blocked"] else "FAIL"
        if not item["blocked"]:
            checks_ok = False
        print(f"  [{status}] {item['name']}: {item['detail']}")

    print()
    rebuild = run_full_rebuild_demo(difficulty_levels=(1, 2, 3))
    print("Full-Rebuild Attack Demo (in-memory, real Block.mine() + external anchor)")
    print(f"  Target tx          : {rebuild['target_tx']} ({rebuild['amount_change']})")
    print(f"  Orig Block 0 hash  : {rebuild['orig_b0_hash'][:24]}...")
    print(f"  Rebuilt B0 hash    : {rebuild['rebuilt_b0_hash'][:24]}...")
    print(f"  Trusted anchor tip : {rebuild['trusted_anchor_tip'][:24]}...")
    print(f"  Rebuilt chain tip  : {rebuild['rebuilt_tip'][:24]}...")
    env = rebuild["env"]
    print(f"  Naive PoW audit    : {'PASS (BYPASSED BY REBUILD)' if rebuild['naive_audit_passed'] else 'FAIL'}")
    print(f"  Disk reload audit  : {'PASS (BYPASSED WITHOUT ANCHOR)' if rebuild['disk_audit_passed'] else 'FAIL'}")
    print(f"  External anchor    : {'FAIL (ANCHOR CAUGHT)' if rebuild['anchor_caught'] else 'PASS (MISSED)'}")
    print(f"  Cascade re-mined   : {rebuild['cascade_remined']}")
    print(f"  Environment        : Python {env['python']} | {env['os']} | {env['cpu']}")
    runs = rebuild["cost_scaling"][0]["runs"] if rebuild["cost_scaling"] else 0
    print(f"  PoW rewrite cost (1 warm-up + median of {runs} runs, altered Block 0):")
    for row in rebuild["cost_scaling"]:
        print(
            f"    diff={row['difficulty']} nonce={row['nonce']:>6} attempts={row['attempts']:>6} "
            f"median={row['median_ms']:>6.2f}ms (+/-{row['stdev_ms']:.2f}ms) hash={row['block_hash']}"
        )
    print("  Timing note        : small sample variance reflects OS scheduling and CPU frequency scaling.")
    print("  Exit code note     : exit 0 means all checks passed and the external anchor caught the rebuild.")

    rebuild_ok = (
        rebuild["naive_audit_passed"]
        and rebuild["disk_audit_passed"]
        and rebuild["anchor_caught"]
        and rebuild["cascade_remined"]
    )
    return 0 if (checks_ok and rebuild_ok) else 1


def _cmd_benchmark(args: argparse.Namespace) -> int:
    """Benchmark Merkle proof scaling and optionally save results as CSV."""
    sizes = _parse_sizes(args.sizes)
    rows = run_benchmarks(sizes, iterations=args.iterations)

    header = (
        f"{'Leaves':>8} {'Depth':>6} {'Build(ms)':>10} {'Proof(us)':>10} "
        f"{'Verify(us)':>11} {'Proof(B)':>9} {'AllLeaves(B)':>13} {'Saved(%)':>9}"
    )
    print(header)
    print("-" * len(header))
    for r in rows:
        print(
            f"{r.leaf_count:>8} {r.tree_depth:>6} {r.build_ms:>10.3f} {r.proof_gen_us:>10.2f} "
            f"{r.verify_us:>11.2f} {r.proof_bytes:>9} {r.full_leaves_bytes:>13} {r.savings_pct:>8.2f}%"
        )

    if not args.no_save:
        csv_path = export_benchmarks_csv(rows, args.output, base_dir=DEFAULT_DATA_DIR)
        print(f"Saved CSV: {csv_path.relative_to(DEFAULT_DATA_DIR.parent)}")

    return 0


def _cmd_report(args: argparse.Namespace) -> int:
    """Generate a self-contained HTML security & benchmark dashboard inside data/."""
    sizes = _parse_sizes(args.sizes)
    if args.chain:
        chain = load_blockchain(
            args.chain,
            base_dir=DEFAULT_DATA_DIR,
            verify=False,
            check_pow=True,
        )
    else:
        chain = _build_sample_chain(difficulty=2, tx_count=5)

    proof = chain.get_proof(0, 0) if chain.height > 0 else None
    html_doc = generate_html_report(
        chain,
        proof=proof,
        block_index=0,
        benchmark_sizes=sizes,
        benchmark_iterations=args.iterations,
    )
    out_path = export_html_report(html_doc, args.output, base_dir=DEFAULT_DATA_DIR)
    rel = out_path.relative_to(DEFAULT_DATA_DIR.parent)
    print(f"Generated HTML Audit Report: {rel}")
    print(f"Open in browser: Start-Process {rel}")
    return 0


DEFAULT_BENCHMARK_ITERATIONS = 50


def _cmd_web(args: argparse.Namespace) -> int:
    """Launch the localhost web security console with entry form and PDF export."""
    return run_web_console(host=args.host, port=args.port, open_browser=not args.no_browser)


def _cmd_menu(_args: argparse.Namespace) -> int:
    """Launch the classic interactive terminal menu."""
    return run_interactive_menu(main)


def build_parser() -> argparse.ArgumentParser:
    """Construct the top-level CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Merkle Tree & SPV Blockchain Verifier CLI"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_demo = sub.add_parser("demo", help="Mine a sample 2-block chain and verify an SPV proof.")
    p_demo.add_argument("--difficulty", type=int, default=2, help="PoW leading hex zeros (0-5).")
    p_demo.add_argument("--tx-count", type=int, default=5, help="Transactions in Block 0.")
    p_demo.add_argument("--save-chain", default="demo_chain.json", help="Output chain JSON inside data/.")
    p_demo.add_argument("--save-proof", default="demo_proof.json", help="Output proof JSON inside data/.")
    p_demo.add_argument("--no-save", action="store_true", help="Do not write JSON artifacts to data/.")
    p_demo.set_defaults(func=_cmd_demo)

    p_verify = sub.add_parser("verify", help="Audit a chain JSON (and optional proof) from data/.")
    p_verify.add_argument("--chain", default="demo_chain.json", help="Chain JSON filename inside data/.")
    p_verify.add_argument("--proof", default=None, help="Optional proof JSON filename inside data/.")
    p_verify.add_argument("--block-index", type=int, default=0, help="Block index for SPV proof check.")
    p_verify.add_argument("--no-pow", action="store_true", help="Skip PoW leading-zero validation.")
    p_verify.set_defaults(func=_cmd_verify)

    p_vis = sub.add_parser("visualize", help="Render an ASCII Merkle Tree and SPV proof path.")
    p_vis.add_argument("--chain", default=None, help="Optional chain JSON inside data/ to visualize.")
    p_vis.add_argument("--block-index", type=int, default=0, help="Block index when --chain is used.")
    p_vis.add_argument("--tx-count", type=int, default=5, help="Sample leaf count (1-64) when no --chain.")
    p_vis.add_argument("--tx-index", type=int, default=None, help="Target leaf index to highlight.")
    p_vis.set_defaults(func=_cmd_visualize)

    p_tamper = sub.add_parser("tamper-demo", help="Run an interactive +1 amount tampering detection demo.")
    p_tamper.add_argument("--chain", default=None, help="Optional chain JSON inside data/ to tamper in-memory.")
    p_tamper.add_argument("--difficulty", type=int, default=2, help="PoW difficulty when mining fresh sample.")
    p_tamper.add_argument("--no-pow", action="store_true", help="Skip PoW validation.")
    p_tamper.set_defaults(func=_cmd_tamper_demo)

    p_sec = sub.add_parser("security-demos", help="Run core cryptographic security attack demonstrations.")
    p_sec.set_defaults(func=_cmd_security_demos)

    p_ext = sub.add_parser("extended-demos", help="Run extended negative checks and full-rebuild attack demo.")
    p_ext.set_defaults(func=_cmd_extended_demos)

    p_bench = sub.add_parser("benchmark", help="Measure Merkle build/proof/verify scaling.")
    p_bench.add_argument(
        "--sizes",
        default=",".join(str(n) for n in DEFAULT_BENCHMARK_SIZES),
        help="Comma-separated leaf counts (e.g. 16,64,256,1024,4096).",
    )
    p_bench.add_argument("--iterations", type=int, default=DEFAULT_BENCHMARK_ITERATIONS, help="Iterations per proof/verify timing.")
    p_bench.add_argument("--output", default="sample_benchmark.csv", help="Output CSV filename inside data/.")
    p_bench.add_argument("--no-save", action="store_true", help="Print results without saving CSV.")
    p_bench.set_defaults(func=_cmd_benchmark)

    p_rep = sub.add_parser("report", help="Generate a standalone HTML security & benchmark audit report.")
    p_rep.add_argument("--chain", default=None, help="Optional chain JSON inside data/ to audit.")
    p_rep.add_argument("--output", default="audit_report.html", help="Output HTML filename inside data/.")
    p_rep.add_argument(
        "--sizes",
        default=",".join(str(n) for n in DEFAULT_BENCHMARK_SIZES),
        help="Comma-separated leaf counts for benchmark section.",
    )
    p_rep.add_argument("--iterations", type=int, default=DEFAULT_BENCHMARK_ITERATIONS, help="Iterations per proof/verify timing.")
    p_rep.set_defaults(func=_cmd_report)

    p_web = sub.add_parser("web", help="Launch the localhost web console (entry form + PDF report).")
    p_web.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1).")
    p_web.add_argument("--port", type=int, default=8080, help="Bind port (default: 8080).")
    p_web.add_argument("--no-browser", action="store_true", help="Do not auto-open browser.")
    p_web.set_defaults(func=_cmd_web)

    p_menu = sub.add_parser("menu", help="Launch the interactive terminal menu [0-8].")
    p_menu.set_defaults(func=_cmd_menu)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point returning a POSIX-compatible exit code."""
    raw_args = list(sys.argv[1:] if argv is None else argv)
    if not raw_args:
        return run_web_console()
    parser = build_parser()
    args = parser.parse_args(raw_args)
    try:
        return int(args.func(args))
    except (MerkleError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
