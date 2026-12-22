"""Interactive CLI menu for Merkle Tree & SPV Verifier."""

from __future__ import annotations

from collections.abc import Callable
import unittest

from src.constants import PROTOCOL_VERSION
from src.pdf_export import export_audit_pdf, generate_audit_pdf_bytes
from src.security_demos import DEMO_TIMESTAMP
from src.transaction import Transaction

MENU_ITEMS: tuple[tuple[str, str], ...] = (
    ("1", "Mine 2-Block Demo Chain & Verify SPV Proof"),
    ("2", "Visualize Merkle Tree & SPV Path (Demo chain, ASCII)"),
    ("3", "Run Live Tampering Attack (+1 Amount)"),
    ("4", "Run Core Cryptographic Security Demos"),
    ("5", "Run O(log n) Scaling Benchmarks (16 -> 4,096)"),
    ("6", "Generate HTML Security Audit Report"),
    ("7", "Run Full Automated Unit Test Suite"),
    ("8", "Extended Security Checks & Full-Rebuild Demo"),
    ("9", "Generate PDF Audit Report (data/audit_report.pdf)"),
    ("0", "Exit"),
)

_DISPATCH_ARGS: dict[str, tuple[str, ...]] = {
    "1": ("demo",),
    "2": ("visualize",),
    "3": ("tamper-demo",),
    "4": ("security-demos",),
    "5": ("benchmark", "--output", "sample_benchmark.csv"),
    "6": ("report", "--output", "audit_report.html"),
    "8": ("extended-demos",),
}


def render_menu() -> str:
    width = 74
    title = f"MERKLE TREE & SPV VERIFIER (v{PROTOCOL_VERSION})"
    lines = [
        "=" * width,
        title.center(width),
        "=" * width,
    ]
    for key, label in MENU_ITEMS:
        lines.append(f"  [{key}] {label}")
    lines.append("-" * width)
    lines.append("Tip: For the live web console, run: py main.py web")
    lines.append("Note: odd->dup means the trailing odd node is paired with itself. Demo chain != Live web ledger.")
    return "\n".join(lines)


def _run_unit_tests() -> int:
    suite = unittest.defaultTestLoader.discover("tests")
    result = unittest.TextTestRunner(verbosity=1).run(suite)
    return 0 if result.wasSuccessful() else 1


def _export_menu_pdf() -> int:
    txs = [
        Transaction("tx-0", "alice", "bob", 100, DEMO_TIMESTAMP),
        Transaction("tx-1", "bob", "carol", 250, DEMO_TIMESTAMP + 1),
        Transaction("tx-2", "carol", "dave", 75, DEMO_TIMESTAMP + 2),
        Transaction("tx-3", "dave", "alice", 40, DEMO_TIMESTAMP + 3),
    ]
    pdf_bytes = generate_audit_pdf_bytes(
        txs,
        report_title="Merkle Tree & SPV Audit Report",
        auditor="Ezaan Zaheer",
        notes="Generated from CLI menu [9]",
    )
    if not pdf_bytes.startswith(b"%PDF-"):
        raise ValueError("Generated audit report is missing %PDF- header.")
    out = export_audit_pdf(pdf_bytes, "audit_report.pdf")
    print(f"PDF generated: {out} ({len(pdf_bytes)} bytes)")
    return 0


def run_interactive_menu(
    dispatcher: Callable[[list[str]], int],
    input_fn: Callable[[str], str] = input,
    open_browser: bool = True,
) -> int:
    _ = open_browser
    while True:
        print()
        print(render_menu())
        raw_choice = input_fn("Select option [0-9]: ").strip()
        if not raw_choice.isdigit():
            print("Invalid selection. Enter a number from 0 to 9.")
            continue
        option = int(raw_choice)
        if not (0 <= option <= 9):
            print("Invalid selection. Enter a number from 0 to 9.")
            continue
        choice = str(option)
        if choice == "0":
            print("Goodbye.")
            return 0
        if choice == "7":
            rc = _run_unit_tests()
            if rc != 0:
                print(f"[WARN] Unit tests exited with code {rc}.")
            continue
        if choice == "9":
            try:
                _export_menu_pdf()
            except Exception as exc:
                print(f"[ERROR] {exc}")
            continue
        args = _DISPATCH_ARGS.get(choice)
        if args is None:
            print("Invalid selection. Enter a number from 0 to 9.")
            continue
        try:
            rc = dispatcher(list(args))
        except SystemExit as exc:
            rc = int(exc.code) if isinstance(exc.code, int) else 1
        if rc != 0:
            print(f"[WARN] Command exited with code {rc}.")
