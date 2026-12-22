"""Hardened localhost web security console with live entries, [1]-[8] suite, and PDF export."""

from __future__ import annotations

import contextlib
import io
import json
import math
import threading
import time
import unittest
import urllib.parse
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from src.block import verify_spv_inclusion
from src.blockchain import Blockchain
from src.bundle import build_bundle, verify_bundle
from src.constants import MAX_TX_PER_BLOCK, PROTOCOL_VERSION
from src.exceptions import MerkleError
from src.menu import MENU_ITEMS
from src.merkle_tree import MerkleTree
from src.pdf_export import export_audit_pdf, generate_audit_pdf_bytes
from src.reporting import export_html_report, generate_html_report
from src.security_demos import (
    DEMO_TIMESTAMP,
    run_all_security_demos,
    run_extended_security_checks,
    run_full_rebuild_demo,
)
from src.storage import DEFAULT_DATA_DIR
from src.transaction import Transaction
from src.visualizer import render_merkle_tree

MAX_BODY_BYTES: int = 64 * 1024
_LOCK = threading.Lock()


class _BadRequestError(Exception):
    pass


class _PayloadTooLargeError(Exception):
    pass


def _default_ledger() -> list[Transaction]:
    return [
        Transaction("tx-0", "alice", "bob", 100, DEMO_TIMESTAMP),
        Transaction("tx-1", "bob", "carol", 250, DEMO_TIMESTAMP + 1),
        Transaction("tx-2", "carol", "dave", 75, DEMO_TIMESTAMP + 2),
        Transaction("tx-3", "dave", "alice", 40, DEMO_TIMESTAMP + 3),
    ]


LEDGER: list[Transaction] = _default_ledger()
BASELINE_ROOT: str = MerkleTree(LEDGER).root


def reset_ledger() -> None:
    global LEDGER, BASELINE_ROOT
    with _LOCK:
        LEDGER = _default_ledger()
        BASELINE_ROOT = MerkleTree(LEDGER).root


def _run_suite_step(step: str, tx_snapshot: list[Transaction]) -> dict[str, Any]:
    if step == "1":
        chain = Blockchain(difficulty=1)
        b0 = chain.add_block(tx_snapshot[:2] or tx_snapshot, timestamp=DEMO_TIMESTAMP)
        b1 = chain.add_block(tx_snapshot[2:] or tx_snapshot[:1], timestamp=DEMO_TIMESTAMP + 10)
        proof = b0.get_proof(0)
        spv_ok = verify_spv_inclusion(b0.header, b0.block_hash, proof, leaf_hash=b0.transactions[0].compute_hash())
        lines = [
            f"[1] 2-Block Demo Chain & SPV Verification (v{PROTOCOL_VERSION})",
            f"  Chain height : {len(chain.blocks)} (difficulty=1)",
            f"  Block 0 root : {b0.header.merkle_root}",
            f"  Block 0 hash : {b0.block_hash} (nonce={b0.header.nonce})",
            f"  Block 1 hash : {b1.block_hash} (nonce={b1.header.nonce})",
            f"  SPV check    : {'PASS' if spv_ok else 'FAIL'}",
        ]
        return {"step": "1", "ok": spv_ok, "output": "\n".join(lines)}

    if step == "2":
        tree = MerkleTree(tx_snapshot)
        idx = min(2, len(tx_snapshot) - 1)
        ascii_tree = render_merkle_tree(tree, highlight_index=idx)
        return {"step": "2", "ok": True, "output": f"[2] ASCII Merkle Tree & SPV Path\n\n{ascii_tree}"}

    if step == "3":
        chain = Blockchain(difficulty=1)
        b0 = chain.add_block(tx_snapshot, timestamp=DEMO_TIMESTAMP)
        orig_root = b0.header.merkle_root
        tampered = [
            Transaction(tx_snapshot[0].tx_id, tx_snapshot[0].sender, tx_snapshot[0].recipient, tx_snapshot[0].amount + 1, tx_snapshot[0].timestamp),
            *tx_snapshot[1:],
        ]
        tampered_root = MerkleTree(tampered).root
        detected = orig_root != tampered_root
        lines = [
            "[3] Live Tampering Attack (+1 Amount)",
            f"  Target tx     : {tx_snapshot[0].tx_id} ({tx_snapshot[0].amount} -> {tx_snapshot[0].amount + 1})",
            f"  Original root : {orig_root}",
            f"  Tampered root : {tampered_root}",
            f"  Detection     : {'CAUGHT (Root diverged)' if detected else 'MISSED'}",
        ]
        return {"step": "3", "ok": detected, "output": "\n".join(lines)}

    if step == "4":
        demos = run_all_security_demos()
        ok = all(d.hardened_blocked for d in demos)
        lines = ["[4] Core Cryptographic Security Demos"]
        for d in demos:
            lines.append(f"  [{'BLOCKED' if d.hardened_blocked else 'OPEN'}] {d.name}: {d.summary}")
        return {"step": "4", "ok": ok, "output": "\n".join(lines)}

    if step == "5":
        sizes = (16, 64, 256, 1024, 4096)
        lines = ["[5] O(log n) Scaling Benchmarks (16 -> 4,096)"]
        for n in sizes:
            leaves = [Transaction(f"t-{i}", "a", "b", i + 1, timestamp=DEMO_TIMESTAMP).compute_hash() for i in range(n)]
            t0 = time.perf_counter()
            tree = MerkleTree.from_leaf_hashes(leaves)
            build_ms = (time.perf_counter() - t0) * 1000.0
            proof = tree.get_proof(n // 2)
            lines.append(f"  n={n:<4} depth={tree.depth:<2} steps={len(proof.steps):<2} build={build_ms:>6.2f}ms root={tree.root[:16]}...")
        return {"step": "5", "ok": True, "output": "\n".join(lines)}

    if step == "6":
        chain = Blockchain(difficulty=1)
        chain.add_block(tx_snapshot, timestamp=DEMO_TIMESTAMP)
        demos = run_all_security_demos()
        html_doc = generate_html_report(chain, demos, [])
        out_path = export_html_report(html_doc, "audit_report.html", base_dir=DEFAULT_DATA_DIR)
        return {"step": "6", "ok": True, "output": f"[6] HTML Security Audit Report Generated\n  Saved: {out_path} ({len(html_doc)} bytes)"}

    if step == "7":
        buf = io.StringIO()
        loader = unittest.TestLoader()
        suite = loader.discover("tests")
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            result = unittest.TextTestRunner(verbosity=1).run(suite)
        summary = f"[7] Automated Unit Test Suite\n  Ran {result.testsRun} tests | Failures: {len(result.failures)} | Errors: {len(result.errors)}"
        return {"step": "7", "ok": result.wasSuccessful(), "output": summary}

    if step == "8":
        checks = run_extended_security_checks()
        rebuild = run_full_rebuild_demo(difficulty_levels=(1, 2, 3), repeats=10)
        lines = [f"[8] Extended Security Checks ({len(checks)} cases)"]
        for c in checks:
            lines.append(f"  [{'PASS' if c['blocked'] else 'FAIL'}] {c['name']}: {c['detail']}")
        lines.extend([
            "",
            "Full-Rebuild Attack Demo (real Block.mine() + external anchor)",
            f"  Naive PoW audit   : {'PASS (BYPASSED)' if rebuild['naive_audit_passed'] else 'FAIL'}",
            f"  Disk reload audit : {'PASS (BYPASSED WITHOUT ANCHOR)' if rebuild['disk_audit_passed'] else 'FAIL'}",
            f"  External anchor   : {'FAIL (ANCHOR CAUGHT)' if rebuild['anchor_caught'] else 'PASS (MISSED)'}",
            f"  Cascade re-mined  : {rebuild['cascade_remined']}",
        ])
        for row in rebuild["cost_scaling"]:
            lines.append(
                f"  diff={row['difficulty']} attempts={row['attempts']} "
                f"median={row['median_ms']:.2f}ms (+/-{row['stdev_ms']:.2f}ms)"
            )
        ok = all(c["blocked"] for c in checks) and rebuild["anchor_caught"]
        return {"step": "8", "ok": ok, "output": "\n".join(lines)}

    raise _BadRequestError(f"Unsupported step: {step!r}")


HTML_PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Merkle Tree &amp; SPV Verifier Workbench</title>
  <style>
    :root {
      --bg: #070d19; --panel: #0f172a; --panel2: #111c33; --border: #1e293b;
      --text: #e2e8f0; --muted: #94a3b8; --accent: #38bdf8; --accent2: #0284c7;
      --ok: #22c55e; --bad: #ef4444; --warn: #eab308;
    }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: "Segoe UI", system-ui, -apple-system, sans-serif; background: radial-gradient(circle at top right, #102040 0%, var(--bg) 52%); color: var(--text); }
    .wrap { max-width: 1180px; margin: 0 auto; padding: 24px 20px 56px; }
    header { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 14px; padding: 18px 20px; border-radius: 14px; background: rgba(15,23,42,0.92); border: 1px solid var(--border); margin-bottom: 16px; }
    .brand-tag { font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.12em; color: var(--accent); font-weight: 700; }
    h1 { margin: 4px 0 0; font-size: 1.5rem; font-weight: 700; letter-spacing: -0.01em; }
    .sub { color: var(--muted); font-size: 0.86rem; margin-top: 4px; }
    .pill { display: inline-flex; align-items: center; gap: 6px; padding: 6px 13px; border-radius: 999px; font-weight: 700; font-size: 0.78rem; letter-spacing: 0.04em; }
    .pill.ok { background: rgba(34,197,94,0.14); color: #86efac; border: 1px solid rgba(34,197,94,0.45); }
    .pill.bad { background: rgba(239,68,68,0.16); color: #fca5a5; border: 1px solid rgba(239,68,68,0.5); }
    .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; margin-bottom: 18px; }
    .kpi { background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 12px 14px; }
    .kpi-label { font-size: 0.74rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.06em; }
    .kpi-val { font-size: 1.15rem; font-weight: 700; margin-top: 4px; color: #f8fafc; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap: 16px; margin-bottom: 18px; }
    .card { background: var(--panel); border: 1px solid var(--border); border-radius: 14px; padding: 18px; box-shadow: 0 10px 28px rgba(0,0,0,0.22); }
    .card h2 { margin: 0 0 12px; font-size: 1.04rem; color: #f8fafc; display: flex; align-items: center; justify-content: space-between; }
    label { display: block; font-size: 0.8rem; color: var(--muted); margin: 9px 0 4px; }
    input { width: 100%; background: var(--panel2); color: var(--text); border: 1px solid #2b3a55; border-radius: 9px; padding: 9px 11px; font-size: 0.9rem; }
    input:focus { outline: none; border-color: var(--accent); }
    .row2 { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
    .btns { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 13px; }
    button { background: var(--accent2); color: #fff; border: 0; border-radius: 9px; padding: 9px 14px; font-weight: 600; cursor: pointer; font-size: 0.86rem; transition: background 0.15s ease; }
    button:hover { background: #0369a1; }
    button.sec { background: #172238; border: 1px solid #2b3a55; color: #e2e8f0; }
    button.sec:hover { background: #223250; }
    button.good { background: #15803d; }
    button.good:hover { background: #166534; }
    button.warn { background: #b45309; }
    button.warn:hover { background: #92400e; }
    button.sm { padding: 5px 9px; font-size: 0.78rem; }
    .steps-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 9px; margin-bottom: 12px; }
    .step-btn { text-align: left; display: flex; flex-direction: column; gap: 2px; padding: 10px 12px; background: var(--panel2); border: 1px solid #263552; border-radius: 10px; }
    .step-btn:hover { border-color: var(--accent); background: #182744; }
    .step-num { font-size: 0.74rem; color: var(--accent); font-weight: 700; text-transform: uppercase; }
    .step-title { font-size: 0.85rem; color: #f1f5f9; font-weight: 600; }
    .kv { font-family: ui-monospace, Consolas, monospace; font-size: 0.8rem; word-break: break-all; background: var(--panel2); padding: 9px 11px; border-radius: 9px; border: 1px solid var(--border); margin-top: 6px; }
    .msg { margin-top: 10px; font-size: 0.84rem; min-height: 1.2em; color: #7dd3fc; }
    .msg.err { color: #fca5a5; }
    table { width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 0.87rem; }
    th, td { text-align: left; padding: 9px 8px; border-bottom: 1px solid var(--border); }
    th { color: var(--muted); font-size: 0.74rem; text-transform: uppercase; letter-spacing: 0.05em; }
    code { font-family: ui-monospace, Consolas, monospace; color: #bae6fd; font-size: 0.8rem; }
    pre { background: #060b14; border: 1px solid var(--border); border-radius: 10px; padding: 13px; overflow: auto; max-height: 300px; font-size: 0.8rem; line-height: 1.45; color: #cbd5e1; margin: 0; }
    .chk { display: flex; align-items: center; gap: 8px; margin-top: 9px; font-size: 0.83rem; color: var(--muted); }
    .chk input { width: auto; }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <div class="brand-tag">Cryptographic Integrity &amp; SPV Workbench</div>
        <h1>Merkle Tree &amp; SPV Security Console</h1>
        <div class="sub">127.0.0.1:8080 &middot; Zero-Dependency SHA-256 (0x00 / 0x01 / 0x02) &middot; Live Ledger (4 entries, depth 2) (4 entries, depth 2) &amp; PDF Audit Export</div>
      </div>
      <div style="display:flex; align-items:center; gap:10px;">
        <span id="statusPill" class="pill ok">INTACT</span>
        
      </div>
    </header>

    <div class="kpis">
      <div class="kpi"><div class="kpi-label">Ledger Entries</div><div class="kpi-val" id="kpiCount">4</div></div>
      <div class="kpi"><div class="kpi-label">Merkle Depth</div><div class="kpi-val" id="kpiDepth">2</div></div>
      <div class="kpi"><div class="kpi-label">Protocol</div><div class="kpi-val">v1.0 (SHA-256)</div></div>
      <div class="kpi"><div class="kpi-label">Security Controls</div><div class="kpi-val">0x00 / 0x01 / 0x02</div></div>
    </div>

    <div class="grid">
      <section class="card">
        <h2>1. Add Transaction Entry</h2>
        <form id="txForm">
          <div class="row2">
            <div>
              <label for="txId">Transaction ID</label>
              <input id="txId" required placeholder="tx-4" maxlength="64" />
            </div>
            <div>
              <label for="amount">Amount (positive integer)</label>
              <input id="amount" type="number" min="1" step="1" required value="50" />
            </div>
          </div>
          <div class="row2">
            <div>
              <label for="sender">Sender</label>
              <input id="sender" required placeholder="alice" maxlength="64" />
            </div>
            <div>
              <label for="recipient">Recipient</label>
              <input id="recipient" required placeholder="bob" maxlength="64" />
            </div>
          </div>
          <div class="btns">
            <button type="submit">Add Entry to Merkle Tree</button>
            <button type="button" class="sec" id="pinBtn">Pin Root as Baseline</button>
            <button type="button" class="sec" id="resetBtn">Reset Demo</button>
          </div>
          <div id="txMsg" class="msg"></div>
        </form>
      </section>

      <section class="card">
        <h2>2. PDF Audit Report Export</h2>
        <label for="repTitle">Report Title</label>
        <input id="repTitle" value="Merkle Tree & SPV Audit Report" maxlength="100" />
        <label for="repAuditor">Auditor / Student Name</label>
        <input id="repAuditor" value="Ezaan Zaheer" maxlength="80" />
        <label for="repNotes">Notes (optional)</label>
        <input id="repNotes" placeholder="e.g. Live viva demonstration ledger" maxlength="180" />
        <label class="chk"><input type="checkbox" id="incChecks" checked /> Include 5 extended security checks in PDF</label>
        <label class="chk"><input type="checkbox" id="saveCopy" checked /> Also save copy to data/audit_report.pdf</label>
        <div class="btns">
          <button type="button" class="good" id="pdfBtn">Generate &amp; Download PDF</button>
        </div>
        <div id="pdfMsg" class="msg"></div>
      </section>
    </div>

    <section class="card" style="margin-bottom:18px;">
      <h2>3. Live Ledger (4 entries, depth 2) (4 entries, depth 2) &amp; Merkle Root</h2>
      <div>Current Root (<span id="txCount">0</span> entries):</div>
      <div id="rootBox" class="kv">-</div>
      <div style="margin-top:8px;">Pinned Baseline Root:</div>
      <div id="baseBox" class="kv">-</div>
      <table>
        <thead>
          <tr><th>#</th><th>TX ID</th><th>Sender</th><th>Recipient</th><th>Amount</th><th>Leaf Hash (0x00)</th><th>Actions</th></tr>
        </thead>
        <tbody id="txBody"></tbody>
      </table>
    </section>

    <section class="card" style="margin-bottom:18px;">
      <h2>4. SPV Proof Bundle &amp; Verifier</h2>
      <div class="btns" style="margin-top:0; margin-bottom:10px;">
        <button type="button" class="sec" id="verifyBtn">Verify Shown Bundle</button>
        <span id="verifyStatus" class="msg" style="margin:6px 0 0 8px;"></span>
      </div>
      <pre id="bundleBox">Click "SPV Proof" on any transaction above to inspect its portable audit bundle.</pre>
    </section>

    <section class="card">
      <h2>5. Security &amp; Audit Suite [1-8]</h2>
      <div class="steps-grid" id="stepsGrid"></div>
      <div id="stepMsg" class="msg" style="margin-bottom:8px;">Select any step [1-8] to run live verification or attack simulation.</div>
      <pre id="stepOutput">Suite output will appear here.</pre>
    </section>
  </div>

  <script>
    const MENU_STEPS = [
      ["1", "Mine 2-Block Demo & Verify SPV"],
      ["2", "Visualize Merkle Tree (ASCII)"],
      ["3", "Live Tampering Attack (+1)"],
      ["4", "Core Security Demos"],
      ["5", "O(log n) Scaling (16 -> 4,096)"],
      ["6", "Generate HTML Audit Report"],
      ["7", "Run Unit Test Suite"],
      ["8", "Extended Checks & Full-Rebuild"]
    ];

    let latestBundle = null;

    function setMsg(id, text, isErr) {
      const el = document.getElementById(id);
      el.textContent = text;
      el.className = isErr ? "msg err" : "msg";
    }

    function renderStepButtons() {
      const grid = document.getElementById("stepsGrid");
      grid.textContent = "";
      MENU_STEPS.forEach(([key, label]) => {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "step-btn";
        const num = document.createElement("span");
        num.className = "step-num";
        num.textContent = "Step [" + key + "]";
        const title = document.createElement("span");
        title.className = "step-title";
        title.textContent = label;
        btn.appendChild(num);
        btn.appendChild(title);
        btn.addEventListener("click", () => runSuiteStep(key, label));
        grid.appendChild(btn);
      });
    }

    async function runSuiteStep(step, label) {
      setMsg("stepMsg", "Running [" + step + "] " + label + "...", false);
      const res = await fetch("/api/suite?step=" + encodeURIComponent(step));
      const data = await res.json();
      document.getElementById("stepOutput").textContent = data.output || JSON.stringify(data, null, 2);
      setMsg("stepMsg", data.ok ? "Step [" + step + "] completed: PASS" : "Step [" + step + "] completed: CHECK/ALERT", !data.ok);
    }

    async function loadState() {
      const res = await fetch("/api/state");
      const data = await res.json();
      const count = data.transactions.length;
      document.getElementById("txCount").textContent = String(count);
      document.getElementById("kpiCount").textContent = String(count);
      document.getElementById("kpiDepth").textContent = String(data.depth ?? 0);
      document.getElementById("rootBox").textContent = data.root;
      document.getElementById("baseBox").textContent = data.baseline_root;

      const pill = document.getElementById("statusPill");
      if (data.tampered) {
        pill.textContent = "TAMPER DETECTED";
        pill.className = "pill bad";
      } else {
        pill.textContent = "INTACT";
        pill.className = "pill ok";
      }

      const txIdInput = document.getElementById("txId");
      if (!txIdInput.value) {
        txIdInput.value = "tx-" + count;
      }

      const tbody = document.getElementById("txBody");
      tbody.textContent = "";
      data.transactions.forEach((t, idx) => {
        const tr = document.createElement("tr");
        [String(idx), t.tx_id, t.sender, t.recipient, String(t.amount)].forEach((val) => {
          const td = document.createElement("td");
          td.textContent = val;
          tr.appendChild(td);
        });
        const tdHash = document.createElement("td");
        const code = document.createElement("code");
        code.textContent = (t.leaf_hash || "").slice(0, 18) + "...";
        tdHash.appendChild(code);
        tr.appendChild(tdHash);

        const tdAct = document.createElement("td");
        const pBtn = document.createElement("button");
        pBtn.type = "button";
        pBtn.className = "sm sec";
        pBtn.textContent = "SPV Proof";
        pBtn.addEventListener("click", () => fetchProof(t.tx_id));

        const tBtn = document.createElement("button");
        tBtn.type = "button";
        tBtn.className = "sm warn";
        tBtn.style.marginLeft = "6px";
        tBtn.textContent = "Tamper +1";
        tBtn.addEventListener("click", () => tamperTx(idx));

        tdAct.appendChild(pBtn);
        tdAct.appendChild(tBtn);
        tr.appendChild(tdAct);
        tbody.appendChild(tr);
      });
    }

    async function fetchProof(txId) {
      const res = await fetch("/api/proof?tx_id=" + encodeURIComponent(txId));
      const data = await res.json();
      latestBundle = data.bundle || null;
      document.getElementById("bundleBox").textContent = JSON.stringify(data.bundle || data, null, 2);
      setMsg("verifyStatus", data.verified ? "Proof PASS (" + data.reason + ")" : "Proof FAIL (" + data.reason + ")", !data.verified);
    }

    async function tamperTx(idx) {
      const res = await fetch("/api/tamper?idx=" + encodeURIComponent(String(idx)), { method: "POST" });
      const data = await res.json();
      if (!res.ok) {
        setMsg("txMsg", "Tamper error: " + (data.error || res.status), true);
        return;
      }
      setMsg("txMsg", "Tampered " + data.tx_id + " (+1). Root diverged from pinned baseline!", true);
      await loadState();
    }

    async function downloadPdf() {
      setMsg("pdfMsg", "Generating PDF report...", false);
      const payload = {
        title: document.getElementById("repTitle").value,
        auditor: document.getElementById("repAuditor").value,
        notes: document.getElementById("repNotes").value,
        include_checks: document.getElementById("incChecks").checked,
        save_copy: document.getElementById("saveCopy").checked
      };
      try {
        const res = await fetch("/api/report.pdf", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload)
        });
        if (!res.ok) {
          const err = await res.json().catch(() => ({ error: "HTTP " + res.status }));
          setMsg("pdfMsg", "PDF failed: " + (err.error || res.status), true);
          return;
        }
        const blob = await res.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = "merkle_audit_report.pdf";
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
        const saved = res.headers.get("X-Saved-Path");
        setMsg("pdfMsg", saved ? "PDF downloaded (also saved to " + saved + ")." : "PDF downloaded.", false);
      } catch (e) {
        setMsg("pdfMsg", "PDF request error: " + e.message, true);
      }
    }

    document.getElementById("txForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const payload = {
        tx_id: document.getElementById("txId").value.trim(),
        sender: document.getElementById("sender").value.trim(),
        recipient: document.getElementById("recipient").value.trim(),
        amount: Number(document.getElementById("amount").value)
      };
      const res = await fetch("/api/tx", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
      });
      const data = await res.json();
      if (!res.ok) {
        setMsg("txMsg", "Error: " + (data.error || res.status), true);
        return;
      }
      document.getElementById("txId").value = "tx-" + data.count;
      setMsg("txMsg", "Added " + payload.tx_id + ". Merkle root updated & pinned.", false);
      await loadState();
    });

    document.getElementById("pinBtn").addEventListener("click", async () => {
      await fetch("/api/baseline", { method: "POST" });
      setMsg("txMsg", "Current Merkle root pinned as trusted baseline.", false);
      await loadState();
    });

    document.getElementById("resetBtn").addEventListener("click", async () => {
      await fetch("/api/reset", { method: "POST" });
      document.getElementById("txId").value = "";
      setMsg("txMsg", "Ledger reset to deterministic demo entries.", false);
      await loadState();
    });

    document.getElementById("verifyBtn").addEventListener("click", async () => {
      if (!latestBundle) {
        setMsg("verifyStatus", "Generate a proof bundle first.", true);
        return;
      }
      const res = await fetch("/api/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(latestBundle)
      });
      const data = await res.json();
      setMsg("verifyStatus", data.verified ? "Verified PASS (" + data.reason + ")" : "Verified FAIL (" + data.reason + ")", !data.verified);
    });

    document.getElementById("pdfBtn").addEventListener("click", downloadPdf);
    document.getElementById("topPdfBtn").addEventListener("click", downloadPdf);

    renderStepButtons();
    loadState();
  </script>
</body>
</html>
"""


class ConsoleHandler(BaseHTTPRequestHandler):
    def _send_security_headers(self, *, is_html: bool = False) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        if is_html:
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; frame-ancestors 'none'",
            )

    def _send_json(self, payload: dict[str, Any], status: int = 200) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self._send_security_headers()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_body(self) -> bytes:
        raw_len = self.headers.get("Content-Length", "0")
        try:
            length = int(raw_len)
        except ValueError as exc:
            raise _BadRequestError("Invalid Content-Length header.") from exc
        if length < 0:
            raise _BadRequestError("Negative Content-Length is not allowed.")
        if length > MAX_BODY_BYTES:
            raise _PayloadTooLargeError(f"Request body exceeds limit of {MAX_BODY_BYTES} bytes.")
        if length == 0:
            return b""
        return self.rfile.read(length)

    def _read_json_dict(self) -> dict[str, Any]:
        raw = self._read_body()
        if not raw:
            return {}
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise _BadRequestError(f"Invalid JSON payload: {exc}") from exc
        if not isinstance(parsed, dict):
            raise _BadRequestError("JSON payload must be an object.")
        return parsed

    def _serve_pdf(self, body: dict[str, Any]) -> None:
        title = str(body.get("title") or "Merkle Tree & SPV Audit Report")[:120]
        auditor = str(body.get("auditor") or "Local Security Console")[:80]
        notes = str(body.get("notes") or "")[:240]
        include_checks = bool(body.get("include_checks", True))
        save_copy = bool(body.get("save_copy", False))

        with _LOCK:
            tx_snapshot = list(LEDGER)
            baseline = BASELINE_ROOT

        checks = run_extended_security_checks() if include_checks else None
        pdf_bytes = generate_audit_pdf_bytes(
            tx_snapshot,
            report_title=title,
            auditor=auditor,
            baseline_root=baseline,
            notes=notes,
            extra_checks=checks,
        )

        saved_rel = ""
        if save_copy:
            saved_path = export_audit_pdf(pdf_bytes, "audit_report.pdf", base_dir=DEFAULT_DATA_DIR)
            saved_rel = str(saved_path.relative_to(DEFAULT_DATA_DIR.parent))

        self.send_response(200)
        self._send_security_headers()
        self.send_header("Content-Type", "application/pdf")
        self.send_header("Content-Disposition", 'attachment; filename="merkle_audit_report.pdf"')
        self.send_header("Content-Length", str(len(pdf_bytes)))
        if saved_rel:
            self.send_header("X-Saved-Path", saved_rel)
        self.end_headers()
        self.wfile.write(pdf_bytes)

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)

        if parsed.path == "/":
            raw = HTML_PAGE.encode("utf-8")
            self.send_response(200)
            self._send_security_headers(is_html=True)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return

        if parsed.path == "/api/state":
            with _LOCK:
                tx_snapshot = list(LEDGER)
                baseline = BASELINE_ROOT
            tree = MerkleTree(tx_snapshot)
            depth = max(1, math.ceil(math.log2(len(tx_snapshot)))) if tx_snapshot else 0
            self._send_json(
                {
                    "version": PROTOCOL_VERSION,
                    "root": tree.root,
                    "baseline_root": baseline,
                    "depth": depth,
                    "tampered": tree.root != baseline,
                    "menu_items": [{"key": k, "label": lbl} for k, lbl in MENU_ITEMS if k != "0"],
                    "transactions": [
                        {
                            "tx_id": t.tx_id,
                            "sender": t.sender,
                            "recipient": t.recipient,
                            "amount": t.amount,
                            "leaf_hash": t.compute_hash(),
                        }
                        for t in tx_snapshot
                    ],
                }
            )
            return

        if parsed.path == "/api/suite":
            step = qs.get("step", [""])[0].strip()
            try:
                with _LOCK:
                    tx_snapshot = list(LEDGER)
                result = _run_suite_step(step, tx_snapshot)
                self._send_json(result)
            except _BadRequestError as exc:
                self._send_json({"error": str(exc)}, 400)
            return

        if parsed.path == "/api/proof":
            tx_id = qs.get("tx_id", [""])[0]
            try:
                with _LOCK:
                    tx_snapshot = list(LEDGER)
                bundle = build_bundle(tx_snapshot, tx_id, block_height=1)
                ok, reason = verify_bundle(bundle)
                self._send_json({"verified": ok, "reason": reason, "bundle": bundle})
            except Exception as exc:
                self._send_json({"verified": False, "reason": str(exc), "bundle": {}}, 400)
            return

        if parsed.path == "/api/report.pdf":
            try:
                self._serve_pdf({"include_checks": True, "save_copy": False})
            except MerkleError as exc:
                self._send_json({"error": str(exc)}, 400)
            return

        self._send_json({"error": "not_found"}, 404)

    def do_POST(self) -> None:
        global BASELINE_ROOT
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)

        try:
            if parsed.path == "/api/tx":
                body = self._read_json_dict()
                raw_amount = body.get("amount")
                if isinstance(raw_amount, bool) or not isinstance(raw_amount, int):
                    raise _BadRequestError("amount must be a positive integer.")
                tx = Transaction(
                    tx_id=body.get("tx_id"),
                    sender=body.get("sender"),
                    recipient=body.get("recipient"),
                    amount=raw_amount,
                    timestamp=int(time.time()),
                )
                with _LOCK:
                    if len(LEDGER) >= MAX_TX_PER_BLOCK:
                        raise _BadRequestError(f"Ledger reached limit of {MAX_TX_PER_BLOCK} transactions.")
                    if any(existing.tx_id == tx.tx_id for existing in LEDGER):
                        raise _BadRequestError(f"Duplicate tx_id: {tx.tx_id!r}.")
                    LEDGER.append(tx)
                    BASELINE_ROOT = MerkleTree(LEDGER).root
                    count = len(LEDGER)
                self._send_json({"ok": True, "count": count, "root": BASELINE_ROOT})
                return

            if parsed.path == "/api/tamper":
                idx = int(qs.get("idx", ["0"])[0])
                with _LOCK:
                    if not (0 <= idx < len(LEDGER)):
                        raise _BadRequestError("Transaction index out of range.")
                    old_root = MerkleTree(LEDGER).root
                    t = LEDGER[idx]
                    LEDGER[idx] = Transaction(t.tx_id, t.sender, t.recipient, t.amount + 1, t.timestamp)
                    new_root = MerkleTree(LEDGER).root
                self._send_json({"tx_id": t.tx_id, "old_root": old_root, "new_root": new_root})
                return

            if parsed.path == "/api/baseline":
                with _LOCK:
                    BASELINE_ROOT = MerkleTree(LEDGER).root
                    root = BASELINE_ROOT
                self._send_json({"ok": True, "baseline_root": root})
                return

            if parsed.path == "/api/reset":
                reset_ledger()
                self._send_json({"ok": True, "baseline_root": BASELINE_ROOT})
                return

            if parsed.path == "/api/verify":
                bundle = self._read_json_dict()
                ok, reason = verify_bundle(bundle)
                self._send_json({"verified": ok, "reason": reason})
                return

            if parsed.path == "/api/report.pdf":
                body = self._read_json_dict()
                self._serve_pdf(body)
                return

            self._send_json({"error": "not_found"}, 404)
        except _PayloadTooLargeError as exc:
            self._send_json({"error": str(exc)}, 413)
        except (_BadRequestError, MerkleError, ValueError, KeyError, TypeError) as exc:
            self._send_json({"error": str(exc)}, 400)

    def log_message(self, format: str, *args: Any) -> None:
        return


def main(host: str = "127.0.0.1", port: int = 8080, *, open_browser: bool = True) -> int:
    try:
        server = ThreadingHTTPServer((host, port), ConsoleHandler)
    except OSError as exc:
        print(f"ERROR: Could not bind {host}:{port} ({exc}). Try: py main.py web --port 8081")
        return 1
    url = f"http://{host}:{port}"
    print(f"Serving Merkle SPV Verifier Web Console on {url} (Ctrl+C to stop)")
    print("Tip: For the interactive terminal menu instead, run: py main.py menu")
    if open_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nWeb console stopped.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
