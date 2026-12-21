from __future__ import annotations

import json
import time
import urllib.parse
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from src.bundle import build_bundle, verify_bundle
from src.merkle_tree import MerkleTree
from src.transaction import Transaction

LEDGER: list[Transaction] = [
    Transaction("tx-1001", "hamdard_treasury", "lab_vendor", 1500, 1700000100),
    Transaction("tx-1002", "fee_office", "cloud_host", 420, 1700000200),
    Transaction("tx-1003", "research_grant", "hw_supplier", 890, 1700000300),
    Transaction("tx-1004", "admin_ops", "isp_billing", 310, 1700000400),
]

HTML_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>Merkle SPV Verifier</title>
<style>
  :root { --bg: #0f172a; --panel: #1e293b; --border: #334155; --text: #f1f5f9; --muted: #94a3b8; --ok: #4ade80; --bad: #f87171; --btn: #2563eb; }
  * { box-sizing: border-box; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; }
  body { margin: 0; background: var(--bg); color: var(--text); padding: 20px; }
  .wrap { max-width: 1120px; margin: 0 auto; }
  header { display: flex; justify-content: space-between; align-items: baseline; border-bottom: 1px solid var(--border); padding-bottom: 12px; margin-bottom: 18px; }
  h1 { margin: 0; font-size: 18px; font-weight: 600; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; }
  .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
  @media (max-width: 820px) { .grid { grid-template-columns: 1fr; } }
  .card { background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: 16px; }
  h2 { margin: 0 0 10px 0; font-size: 14px; font-weight: 600; color: #cbd5e1; }
  .row { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 10px; }
  input, textarea { background: #0b1120; color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 7px 9px; font-size: 13px; }
  input { flex: 1; min-width: 100px; }
  textarea { width: 100%; min-height: 150px; resize: vertical; }
  button { background: var(--btn); color: #fff; border: none; padding: 7px 12px; border-radius: 6px; cursor: pointer; font-size: 13px; }
  button.sec { background: #334155; }
  button.danger { background: #991b1b; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; margin-top: 8px; }
  th, td { text-align: left; padding: 6px 8px; border-bottom: 1px solid var(--border); }
  pre { background: #0b1120; border: 1px solid var(--border); padding: 10px; border-radius: 6px; overflow-x: auto; font-size: 12px; max-height: 260px; }
  .ok { color: var(--ok); font-weight: 600; }
  .bad { color: var(--bad); font-weight: 600; }
  .muted { color: var(--muted); font-size: 12px; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>Merkle Tree &amp; SPV Verifier</h1>
    <div class="mono muted">Root: <span id="rootHash">loading...</span></div>
  </header>

  <div class="grid">
    <div class="card">
      <h2>Block Transactions</h2>
      <div class="row">
        <input id="txId" placeholder="tx_id (e.g. tx-1005)" />
        <input id="sender" placeholder="sender" />
        <input id="recipient" placeholder="recipient" />
        <input id="amount" type="number" placeholder="amount" />
        <button onclick="addTx()">Add</button>
      </div>
      <table>
        <thead><tr><th>ID</th><th>From</th><th>To</th><th>Amt</th><th>Actions</th></tr></thead>
        <tbody id="txRows"></tbody>
      </table>
      <div id="tamperMsg" class="mono" style="margin-top:10px;"></div>
    </div>

    <div class="card">
      <h2>SPV Audit Bundle (Generate &amp; Verify)</h2>
      <div class="muted" style="margin-bottom:8px;">Click "Proof" on any transaction, or edit the JSON below to test tamper rejection.</div>
      <textarea id="bundleBox" class="mono" placeholder="SPV bundle JSON will appear here..."></textarea>
      <div class="row" style="margin-top:8px;">
        <button onclick="verifyCustomBundle()">Verify Bundle JSON</button>
        <span id="verifyStatus" class="mono" style="align-self:center;"></span>
      </div>
    </div>
  </div>
</div>

<script>
async function loadState() {
  const res = await fetch('/api/state');
  const data = await res.json();
  document.getElementById('rootHash').textContent = data.root;
  const tbody = document.getElementById('txRows');
  tbody.innerHTML = '';
  data.transactions.forEach((tx, idx) => {
    const tr = document.createElement('tr');
    tr.innerHTML = `
      <td class="mono">${tx.tx_id}</td>
      <td>${tx.sender}</td>
      <td>${tx.recipient}</td>
      <td class="mono">${tx.amount}</td>
      <td>
        <button class="sec" onclick="getProof('${tx.tx_id}')">Proof</button>
        <button class="danger" onclick="tamperTx(${idx})">Mutate +1</button>
      </td>`;
    tbody.appendChild(tr);
  });
}

async function addTx() {
  const payload = {
    tx_id: document.getElementById('txId').value.trim(),
    sender: document.getElementById('sender').value.trim(),
    recipient: document.getElementById('recipient').value.trim(),
    amount: Number(document.getElementById('amount').value)
  };
  const res = await fetch('/api/tx', { method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify(payload) });
  const data = await res.json();
  if (!res.ok) { alert(data.error || 'Invalid transaction'); return; }
  document.getElementById('txId').value = '';
  document.getElementById('amount').value = '';
  loadState();
}

async function getProof(txId) {
  const res = await fetch('/api/proof?tx_id=' + encodeURIComponent(txId));
  const data = await res.json();
  document.getElementById('bundleBox').value = JSON.stringify(data.bundle, null, 2);
  document.getElementById('verifyStatus').innerHTML = data.verified
    ? '<span class="ok">VALID (' + data.reason + ')</span>'
    : '<span class="bad">INVALID (' + data.reason + ')</span>';
}

async function tamperTx(idx) {
  const res = await fetch('/api/tamper?idx=' + idx, { method: 'POST' });
  const data = await res.json();
  document.getElementById('tamperMsg').innerHTML =
    '<span class="bad">Root changed on ' + data.tx_id + ':</span><br>' +
    'Before: ' + data.old_root.slice(0, 24) + '...<br>' +
    'After:  ' + data.new_root.slice(0, 24) + '...';
  loadState();
}

async function verifyCustomBundle() {
  const raw = document.getElementById('bundleBox').value;
  const res = await fetch('/api/verify', { method: 'POST', headers: {'Content-Type':'application/json'}, body: raw });
  const data = await res.json();
  document.getElementById('verifyStatus').innerHTML = data.verified
    ? '<span class="ok">VALID (' + data.reason + ')</span>'
    : '<span class="bad">REJECTED (' + data.reason + ')</span>';
}

loadState();
</script>
</body>
</html>
"""


class ConsoleHandler(BaseHTTPRequestHandler):
    def _send_json(self, payload: dict, status: int = 200) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_body(self) -> bytes:
        length = int(self.headers.get("Content-Length", "0"))
        return self.rfile.read(min(length, 1024 * 256))

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)

        if parsed.path == "/":
            raw = HTML_PAGE.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return

        if parsed.path == "/api/state":
            tree = MerkleTree(LEDGER)
            self._send_json({
                "root": tree.root,
                "transactions": [
                    {"tx_id": t.tx_id, "sender": t.sender, "recipient": t.recipient, "amount": t.amount}
                    for t in LEDGER
                ],
            })
            return

        if parsed.path == "/api/proof":
            tx_id = qs.get("tx_id", [""])[0]
            try:
                bundle = build_bundle(LEDGER, tx_id, block_height=1)
                ok, reason = verify_bundle(bundle)
                self._send_json({"verified": ok, "reason": reason, "bundle": bundle})
            except Exception as exc:
                self._send_json({"verified": False, "reason": str(exc), "bundle": {}}, 400)
            return

        self._send_json({"error": "not_found"}, 404)

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)

        if parsed.path == "/api/tx":
            try:
                body = json.loads(self._read_body().decode("utf-8"))
                tx = Transaction(
                    body["tx_id"],
                    body["sender"],
                    body["recipient"],
                    int(body["amount"]),
                    int(time.time()),
                )
                LEDGER.append(tx)
                self._send_json({"ok": True, "count": len(LEDGER)})
            except Exception as exc:
                self._send_json({"error": str(exc)}, 400)
            return

        if parsed.path == "/api/tamper":
            try:
                idx = int(qs.get("idx", ["0"])[0])
                old_root = MerkleTree(LEDGER).root
                t = LEDGER[idx]
                LEDGER[idx] = Transaction(t.tx_id, t.sender, t.recipient, t.amount + 1, t.timestamp)
                new_root = MerkleTree(LEDGER).root
                self._send_json({"tx_id": t.tx_id, "old_root": old_root, "new_root": new_root})
            except Exception as exc:
                self._send_json({"error": str(exc)}, 400)
            return

        if parsed.path == "/api/verify":
            try:
                bundle = json.loads(self._read_body().decode("utf-8"))
                ok, reason = verify_bundle(bundle)
                self._send_json({"verified": ok, "reason": reason})
            except Exception as exc:
                self._send_json({"verified": False, "reason": f"invalid_json: {exc}"}, 400)
            return

        self._send_json({"error": "not_found"}, 404)

    def log_message(self, format: str, *args) -> None:
        return


def main(host: str = "127.0.0.1", port: int = 8080) -> None:
    server = ThreadingHTTPServer((host, port), ConsoleHandler)
    url = f"http://{host}:{port}"
    print(f"Serving Merkle SPV Verifier on {url} (Ctrl+C to stop)")
    try:
        webbrowser.open(url)
    except Exception:
        pass
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
