from __future__ import annotations

import json
import urllib.parse
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from src.bundle import build_bundle, verify_bundle
from src.forensics import run_forensics_diff
from src.transaction import Transaction

DEMO_TXS = [
    Transaction(f"tx-{i}", "alice", "bob", 25 + i, 1700000000 + i)
    for i in range(4)
]

HTML_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>Merkle Tree & SPV Security Console</title>
<style>
  :root { --bg: #0b1020; --card: #131a2e; --border: #253052; --text: #e6edf7; --muted: #8fa1c7; --ok: #22c55e; --bad: #ef4444; --accent: #38bdf8; }
  * { box-sizing: border-box; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
  body { margin: 0; background: var(--bg); color: var(--text); padding: 24px; }
  .wrap { max-width: 1050px; margin: 0 auto; }
  header { display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid var(--border); padding-bottom: 14px; margin-bottom: 20px; }
  .badge { background: #102a43; color: var(--accent); border: 1px solid var(--accent); padding: 4px 10px; border-radius: 999px; font-size: 12px; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 16px; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 16px; }
  h2 { margin: 0 0 12px 0; font-size: 15px; color: var(--accent); text-transform: uppercase; letter-spacing: 0.05em; }
  button { background: #1e293b; color: var(--text); border: 1px solid var(--border); padding: 8px 12px; border-radius: 6px; cursor: pointer; margin: 4px 4px 4px 0; }
  button:hover { border-color: var(--accent); }
  button.danger { border-color: var(--bad); color: #fecaca; }
  pre { background: #070b16; border: 1px solid var(--border); padding: 12px; border-radius: 8px; overflow-x: auto; font-size: 12px; line-height: 1.45; }
  .ok { color: var(--ok); font-weight: bold; }
  .bad { color: var(--bad); font-weight: bold; }
  .muted { color: var(--muted); font-size: 12px; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <div style="font-size:20px;font-weight:bold;">MERKLE TREE & SPV SECURITY CONSOLE</div>
      <div class="muted">Zero-Dependency Python Engine | SHA-256 Domain-Separated | Live Audit UI</div>
    </div>
    <span class="badge">LIVE LOCAL NODE :8080</span>
  </header>

  <div class="grid">
    <div class="card">
      <h2>1. SPV Inclusion & Bundle Audit</h2>
      <div class="muted">Select a transaction to generate & cryptographically verify its portable SPV bundle:</div>
      <div style="margin-top:10px;">
        <button onclick="verifyTx('tx-0')">Verify tx-0</button>
        <button onclick="verifyTx('tx-1')">Verify tx-1</button>
        <button onclick="verifyTx('tx-2')">Verify tx-2</button>
        <button onclick="verifyTx('tx-3')">Verify tx-3</button>
      </div>
      <div id="spvStatus" style="margin-top:10px;"></div>
      <pre id="spvOut">Click a transaction above to inspect its SPV bundle...</pre>
    </div>

    <div class="card">
      <h2>2. Adversarial Tamper Forensics</h2>
      <div class="muted">Inject a +1 amount mutation and trace the exact Merkle root divergence & blast radius:</div>
      <div style="margin-top:10px;">
        <button class="danger" onclick="runTamper(0)">Tamper tx-0 (+1)</button>
        <button class="danger" onclick="runTamper(1)">Tamper tx-1 (+1)</button>
        <button class="danger" onclick="runTamper(2)">Tamper tx-2 (+1)</button>
      </div>
      <div id="tamperStatus" style="margin-top:10px;"></div>
      <pre id="tamperOut">Click a tamper button to run forensic diff...</pre>
    </div>
  </div>
</div>

<script>
async function verifyTx(txId) {
  const res = await fetch('/api/proof?tx_id=' + encodeURIComponent(txId));
  const data = await res.json();
  document.getElementById('spvStatus').innerHTML = data.verified
    ? '<span class="ok">[PASS] SPV Bundle & Merkle Proof Verified (' + data.reason + ')</span>'
    : '<span class="bad">[FAIL] Verification Rejected (' + data.reason + ')</span>';
  document.getElementById('spvOut').textContent = JSON.stringify(data.bundle, null, 2);
}

async function runTamper(idx) {
  const res = await fetch('/api/tamper?tx_index=' + idx);
  const data = await res.json();
  document.getElementById('tamperStatus').innerHTML =
    '<span class="bad">[ALERT] Integrity Breach Detected on ' + data.target_tx + ' (' + data.amount_change + ')</span>';
  document.getElementById('tamperOut').textContent = JSON.stringify(data, null, 2);
}
verifyTx('tx-0');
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

        if parsed.path == "/api/proof":
            tx_id = qs.get("tx_id", ["tx-0"])[0]
            try:
                bundle = build_bundle(DEMO_TXS, tx_id, block_height=1)
                ok, reason = verify_bundle(bundle)
                self._send_json({"verified": ok, "reason": reason, "bundle": bundle})
            except Exception as exc:
                self._send_json({"verified": False, "reason": str(exc), "bundle": {}}, 400)
            return

        if parsed.path == "/api/tamper":
            try:
                idx = int(qs.get("tx_index", ["0"])[0])
                result = run_forensics_diff(idx)
                self._send_json(result)
            except Exception as exc:
                self._send_json({"error": str(exc)}, 400)
            return

        self._send_json({"error": "not_found"}, 404)

    def log_message(self, format: str, *args) -> None:
        return  # Keep terminal clean during demos


def main(host: str = "127.0.0.1", port: int = 8080) -> None:
    server = ThreadingHTTPServer((host, port), ConsoleHandler)
    url = f"http://{host}:{port}"
    print(f"[*] Merkle Tree & SPV Security Console running at {url}")
    print("[*] Press Ctrl+C to stop.")
    try:
        webbrowser.open(url)
    except Exception:
        pass
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Console stopped.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
