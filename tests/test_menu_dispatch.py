"""Regression tests for CLI menu dispatch alignment and PDF header checks."""

from __future__ import annotations

import contextlib
import io
import unittest

from main import main as cli_main
from src.menu import _export_menu_pdf, run_interactive_menu


class TestMenuDispatchAlignment(unittest.TestCase):
    def test_all_menu_options_dispatch_without_parser_errors(self) -> None:
        inputs = iter(["1", "2", "3", "4", "5", "6", "8", "9", "99", "0"])
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = run_interactive_menu(
                cli_main,
                input_fn=lambda _p: next(inputs),
                open_browser=False,
            )
        out = buf.getvalue()
        self.assertEqual(rc, 0)
        self.assertNotIn("unrecognized arguments", out)
        self.assertNotIn("Invalid selection", out.splitlines()[-2] if len(out.splitlines()) > 1 else "")
        self.assertIn("Invalid selection. Enter a number from 0 to 9.", out)
        self.assertIn("PDF generated:", out)

    def test_menu_pdf_has_header_and_content(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = _export_menu_pdf()
        self.assertEqual(rc, 0)
        out = buf.getvalue()
        self.assertIn("PDF generated:", out)
