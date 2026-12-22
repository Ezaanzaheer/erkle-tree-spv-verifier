"""Self-contained, XSS-safe HTML audit report generator for presentations and reviews."""

from __future__ import annotations

import html
import os
import tempfile
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path

from src.benchmarks import DEFAULT_BENCHMARK_SIZES, run_benchmarks
from src.blockchain import Blockchain
from src.constants import MAX_FILE_SIZE_BYTES
from src.exceptions import PersistenceError, ValidationError
from src.merkle_tree import MerkleProof
from src.security_demos import run_all_security_demos
from src.storage import DEFAULT_DATA_DIR, resolve_safe_path

_HTML_SUFFIXES: frozenset[str] = frozenset({".html"})


def _esc(value: object) -> str:
    """HTML-escape any dynamic value to prevent markup or script injection."""
    return html.escape(str(value), quote=True)


def generate_html_report(
    chain: Blockchain,
    *,
    proof: MerkleProof | None = None,
    block_index: int = 0,
    benchmark_sizes: Sequence[int] = DEFAULT_BENCHMARK_SIZES,
    benchmark_iterations: int = 30,
) -> str:
    """Build a standalone, offline-ready HTML security and benchmark dashboard."""
    if not isinstance(chain, Blockchain):
        raise ValidationError("chain must be a Blockchain instance.")
    if proof is not None and not isinstance(proof, MerkleProof):
        raise ValidationError("proof must be a MerkleProof instance.")

    audit_errors = chain.audit_chain(check_pow=True)
    chain_ok = not audit_errors
    demos = run_all_security_demos()
    demos_blocked = sum(1 for d in demos if d.vulnerability_reproduced and d.hardened_blocked)
    bench_rows = run_benchmarks(benchmark_sizes, iterations=benchmark_iterations)
    max_savings = max((row.savings_pct for row in bench_rows), default=0.0)
    generated_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    spv_status = "N/A"
    if proof is not None and chain.height > 0:
        spv_ok = chain.verify_tx_inclusion(block_index, proof, check_pow=True)
        spv_status = "PASS" if spv_ok else "FAIL"

    block_rows_html = []
    for block in chain.blocks:
        hdr = block.header
        pow_badge = '<span class="pill pass">VALID</span>' if block.verify(check_pow=True) else '<span class="pill fail">INVALID</span>'
        block_rows_html.append(
            "<tr>"
            f"<td>{hdr.index}</td>"
            f"<td>{hdr.tx_count}</td>"
            f"<td>{hdr.nonce}</td>"
            f"<td><code>{_esc(hdr.merkle_root[:20])}...</code></td>"
            f"<td><code>{_esc(block.block_hash[:20])}...</code></td>"
            f"<td>{pow_badge}</td>"
            "</tr>"
        )

    demo_rows_html = []
    for demo in demos:
        ok = demo.vulnerability_reproduced and demo.hardened_blocked
        badge = '<span class="pill pass">BLOCKED</span>' if ok else '<span class="pill fail">FAILED</span>'
        demo_rows_html.append(
            "<tr>"
            f"<td><strong>{_esc(demo.name)}</strong></td>"
            f"<td>{badge}</td>"
            f"<td>{_esc(demo.summary)}</td>"
            "</tr>"
        )

    bench_rows_html = []
    for row in bench_rows:
        bar_width = max(0.0, min(100.0, row.savings_pct))
        bench_rows_html.append(
            "<tr>"
            f"<td>{row.leaf_count:,}</td>"
            f"<td>{row.tree_depth}</td>"
            f"<td>{row.build_ms:.3f} ms</td>"
            f"<td>{row.verify_us:.2f} us</td>"
            f"<td>{row.proof_bytes:,} B</td>"
            f"<td>{row.full_leaves_bytes:,} B</td>"
            "<td>"
            f'<div class="bar-wrap"><div class="bar-fill" style="width:{bar_width:.2f}%"></div></div>'
            f'<span class="bar-label">{row.savings_pct:.2f}%</span>'
            "</td>"
            "</tr>"
        )

    error_banner = ""
    if audit_errors:
        items = "".join(f"<li>{_esc(err)}</li>" for err in audit_errors)
        error_banner = f'<div class="alert"><strong>Audit Violations Detected:</strong><ul>{items}</ul></div>'

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Merkle Tree &amp; SPV Security Audit Report</title>
  <style>
    :root {{ --bg: #0f172a; --card: #1e293b; --text: #e2e8f0; --muted: #94a3b8; --accent: #38bdf8; --ok: #22c55e; --bad: #ef4444; --border: #334155; }}
    * {{ box-sizing: border-box; }}
    body {{ margin: 0; font-family: system-ui, -apple-system, Segoe UI, sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; }}
    .wrap {{ max-width: 1080px; margin: 0 auto; padding: 32px 20px 56px; }}
    header {{ display: flex; justify-content: space-between; align-items: baseline; flex-wrap: wrap; gap: 12px; border-bottom: 1px solid var(--border); padding-bottom: 16px; margin-bottom: 24px; }}
    h1 {{ margin: 0; font-size: 1.65rem; }}
    h2 {{ margin: 28px 0 12px; font-size: 1.15rem; color: var(--accent); }}
    .meta {{ color: var(--muted); font-size: 0.9rem; }}
    .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 14px; }}
    .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 16px; }}
    .card .label {{ font-size: 0.8rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }}
    .card .val {{ font-size: 1.45rem; font-weight: 700; margin-top: 6px; }}
    .pass-txt {{ color: var(--ok); }}
    .fail-txt {{ color: var(--bad); }}
    table {{ width: 100%; border-collapse: collapse; background: var(--card); border: 1px solid var(--border); border-radius: 10px; overflow: hidden; font-size: 0.92rem; }}
    th, td {{ padding: 10px 12px; border-bottom: 1px solid var(--border); text-align: left; vertical-align: top; }}
    th {{ background: #162033; color: var(--muted); font-weight: 600; font-size: 0.82rem; text-transform: uppercase; }}
    tr:last-child td {{ border-bottom: none; }}
    code {{ font-family: ui-monospace, Consolas, monospace; font-size: 0.86rem; color: #bae6fd; }}
    .pill {{ display: inline-block; padding: 2px 9px; border-radius: 999px; font-size: 0.76rem; font-weight: 700; }}
    .pill.pass {{ background: rgba(34, 197, 94, 0.16); color: #86efac; border: 1px solid rgba(34, 197, 94, 0.4); }}
    .pill.fail {{ background: rgba(239, 68, 68, 0.16); color: #fca5a5; border: 1px solid rgba(239, 68, 68, 0.4); }}
    .bar-wrap {{ display: inline-block; width: 110px; height: 9px; background: #0f172a; border-radius: 999px; overflow: hidden; vertical-align: middle; margin-right: 8px; border: 1px solid var(--border); }}
    .bar-fill {{ height: 100%; background: linear-gradient(90deg, #0ea5e9, #22c55e); }}
    .bar-label {{ font-size: 0.84rem; font-weight: 600; }}
    .alert {{ margin-top: 16px; background: rgba(239, 68, 68, 0.12); border: 1px solid rgba(239, 68, 68, 0.5); border-radius: 10px; padding: 12px 16px; color: #fecaca; }}
    footer {{ margin-top: 36px; color: var(--muted); font-size: 0.82rem; text-align: center; }}
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <h1>Merkle Tree &amp; SPV Blockchain Audit Report</h1>
        <div class="meta">Chain ID: <code>{_esc(chain.chain_id)}</code> &middot; Protocol v{_esc(chain.version)} &middot; {_esc(chain.algo)} (0x00 / 0x01 / 0x02 domain separation)</div>
      </div>
      <div class="meta">Generated: {_esc(generated_utc)}</div>
    </header>

    <section class="grid">
      <div class="card">
        <div class="label">Chain Integrity</div>
        <div class="val {'pass-txt' if chain_ok else 'fail-txt'}">{'PASS' if chain_ok else 'FAIL'}</div>
      </div>
      <div class="card">
        <div class="label">Chain Height / PoW</div>
        <div class="val">{chain.height} blocks (diff={chain.difficulty})</div>
      </div>
      <div class="card">
        <div class="label">Attacks Blocked</div>
        <div class="val pass-txt">{demos_blocked} / {len(demos)}</div>
      </div>
      <div class="card">
        <div class="label">Peak SPV Savings</div>
        <div class="val">{max_savings:.2f}%</div>
      </div>
      <div class="card">
        <div class="label">SPV Proof Check</div>
        <div class="val {'pass-txt' if spv_status == 'PASS' else ''}">{_esc(spv_status)}</div>
      </div>
    </section>

    {error_banner}

    <h2>1. Audited Blocks</h2>
    <table>
      <thead>
        <tr><th>Index</th><th>Tx Count</th><th>Nonce</th><th>Merkle Root</th><th>Block Hash</th><th>Status</th></tr>
      </thead>
      <tbody>{''.join(block_rows_html) or '<tr><td colspan="6">No blocks in chain.</td></tr>'}</tbody>
    </table>

    <h2>2. Cryptographic Attack Simulations</h2>
    <table>
      <thead>
        <tr><th>Attack Scenario</th><th>Defense</th><th>Technical Mitigation</th></tr>
      </thead>
      <tbody>{''.join(demo_rows_html)}</tbody>
    </table>

    <h2>3. O(log n) SPV Scaling Benchmarks</h2>
    <table>
      <thead>
        <p class="meta">Note: Microsecond timings fluctuate due to OS scheduling; compare trends across repeated runs (median &amp; stdev).</p>
      <tr><th>Leaves</th><th>Depth</th><th>Build</th><th>Verify</th><th>Proof Size</th><th>Full Leaves</th><th>Bandwidth Saved</th></tr>
      </thead>
      <tbody>{''.join(bench_rows_html)}</tbody>
    </table>

    <footer>Zero-dependency Python Merkle Tree &amp; SPV Verifier &middot; Offline Self-Contained Audit Report</footer>
  </div>
</body>
</html>
"""


def export_html_report(
    html_content: str,
    filename: str | Path = "audit_report.html",
    *,
    base_dir: Path | str = DEFAULT_DATA_DIR,
) -> Path:
    """Atomically write an HTML report inside base_dir with strict path and size guards."""
    if not isinstance(html_content, str) or not html_content.strip():
        raise ValidationError("html_content must be a non-empty string.")

    target = resolve_safe_path(
        filename,
        base_dir=base_dir,
        allowed_suffixes=_HTML_SUFFIXES,
        must_exist=False,
    )
    payload = html_content.encode("utf-8")
    if len(payload) > MAX_FILE_SIZE_BYTES:
        raise PersistenceError(
            f"HTML report ({len(payload)} bytes) exceeds limit of {MAX_FILE_SIZE_BYTES} bytes."
        )

    tmp_path: Path | None = None
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, raw_tmp = tempfile.mkstemp(dir=target.parent, prefix=".tmp_", suffix=".html")
        tmp_path = Path(raw_tmp)
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, target)
        tmp_path = None
    except OSError as exc:
        raise PersistenceError(f"Failed to write HTML report {target.name!r}: {exc}") from exc
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass

    return target
