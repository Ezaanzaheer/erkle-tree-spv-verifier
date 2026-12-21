"""Unit tests for pure-Python PDF export and hardened localhost web console."""

from __future__ import annotations

import http.client
import json
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

from src import web_console
from src.exceptions import PersistenceError, ValidationError
from src.pdf_export import export_audit_pdf, generate_audit_pdf_bytes
from src.transaction import Transaction


class TestPdfExport(unittest.TestCase):
    def test_generate_pdf_intact_tampered_and_multipage(self) -> None:
        txs = [
            Transaction(f"tx-{i}", "alice", "bob", 10 + i, timestamp=1700000000 + i)
            for i in range(45)
        ]
        pdf_bytes = generate_audit_pdf_bytes(
            txs,
            report_title="Viva Audit Report",
            auditor="Ezaan Zaheer",
            baseline_root="0" * 64,
            notes="Tamper check",
        )
        self.assertTrue(pdf_bytes.startswith(b"%PDF-1.4\n"))
        self.assertTrue(pdf_bytes.endswith(b"%%EOF\n"))
        self.assertIn(b"TAMPER DETECTED", pdf_bytes)
        self.assertIn(b"Page 2 of", pdf_bytes)

    def test_export_pdf_atomic_and_safe_paths(self) -> None:
        pdf_bytes = generate_audit_pdf_bytes([Transaction("tx-0", "a", "b", 1, timestamp=1700000000)])
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            out = export_audit_pdf(pdf_bytes, "out.pdf", base_dir=base)
            self.assertTrue(out.exists())
            self.assertEqual(out.read_bytes(), pdf_bytes)
            with self.assertRaises(PersistenceError):
                export_audit_pdf(pdf_bytes, "../escape.pdf", base_dir=base)
            with self.assertRaises(PersistenceError):
                export_audit_pdf(pdf_bytes, "wrong.txt", base_dir=base)
            with self.assertRaises(ValidationError):
                export_audit_pdf(b"not a pdf", "bad.pdf", base_dir=base)


class TestWebConsole(unittest.TestCase):
    def setUp(self) -> None:
        web_console.reset_ledger()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), web_console.ConsoleHandler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        web_console.reset_ledger()

    def _request(self, method: str, path: str, body: bytes | None = None, headers: dict[str, str] | None = None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            return resp.status, dict(resp.getheaders()), resp.read()
        finally:
            conn.close()

    def test_homepage_headers_entry_tamper_and_pdf_download(self) -> None:
        status, headers, raw = self._request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("text/html", headers.get("Content-Type", ""))
        self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(headers.get("X-Frame-Options"), "DENY")
        self.assertIn("Content-Security-Policy", headers)
        self.assertIn(b"Download Audit PDF", raw)

        # Add entry from webpage API
        payload = json.dumps({"tx_id": "tx-web-1", "sender": "ezaan", "recipient": "auditor", "amount": 500}).encode("utf-8")
        status, _, raw = self._request("POST", "/api/tx", body=payload, headers={"Content-Type": "application/json"})
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["count"], 5)

        # Tamper +1 and verify state reports tampered=True
        status, _, _ = self._request("POST", "/api/tamper?idx=0")
        self.assertEqual(status, 200)
        status, _, state_raw = self._request("GET", "/api/state")
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(state_raw)["tampered"])

        # Generate and download PDF from webpage API
        pdf_req = json.dumps({"title": "Live Test PDF", "auditor": "Ezaan", "include_checks": True, "save_copy": False}).encode("utf-8")
        status, headers, pdf_raw = self._request("POST", "/api/report.pdf", body=pdf_req, headers={"Content-Type": "application/json"})
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("Content-Type"), "application/pdf")
        self.assertTrue(pdf_raw.startswith(b"%PDF-1.4\n"))
        self.assertIn(b"tx-web-1", pdf_raw)
        self.assertIn(b"TAMPER DETECTED", pdf_raw)

    def test_content_length_limits_and_validation(self) -> None:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.putrequest("POST", "/api/tx")
            conn.putheader("Content-Length", str(web_console.MAX_BODY_BYTES + 10))
            conn.endheaders()
            resp = conn.getresponse()
            resp.read()
            self.assertEqual(resp.status, 413)
        finally:
            conn.close()

        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.putrequest("POST", "/api/tx")
            conn.putheader("Content-Length", "-5")
            conn.endheaders()
            resp = conn.getresponse()
            resp.read()
            self.assertEqual(resp.status, 400)
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
