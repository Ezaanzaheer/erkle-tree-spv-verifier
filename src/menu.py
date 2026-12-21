"""Interactive CLI menu for Merkle Tree & SPV Verifier."""

from __future__ import annotations

from collections.abc import Callable

from src.constants import PROTOCOL_VERSION
from src.pdf_export import export_audit_pdf, generate_audit_pdf_bytes
from src.security_demos import DEMO_TIMESTAMP
from src.transaction import Transaction

MENU_ITEMS: tuple[tuple[str, str], ...] = (
    ("1", "Mine 2-Block Demo Chain & Verify SPV Proof"),
    ("2", "Visualize Merkle Tree & SPV Path (ASCII)"),
    ("3", "Run Live Tampering Attack (+1 Amount)"),
    ("4", "Run Core Cryptographic Security Demos"),
    ("5", "Run O(log n) Scaling Benchmarks (16 -> 4,096)"),
    ("6", "Generate & Open HTML Security Audit Report"),
    ("7", "Run Full Automated Unit Test Suite"),
    ("8", "Extended Security Checks & Full-Rebuild Demo"),
    ("9", "Launch Live Web Console (Entry + Tamper + Proof)"),
    ("10", "Generate PDF Audit Report (data/audit_report.pdf)"),
    ("0", "Exit"),
)

_DISPATCH_ARGS: dict[str, tuple[str, ...]] = {
    "1": ("demo",),
    "2": ("demo", "--visualize"),
    "3": ("tamper-demo",),
    "4": ("demos",),
    "5": ("benchmark", "--csv", "sample_benchmark.csv"),
    "6": ("report", "--open"),
    "7": ("test",),
    "8": ("extended-demos",),
    "9": ("web",),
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
        lines.append(f"  [{key:>2}] {label}")
    lines.append("-" * width)
    return "\n".join(lines)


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
        notes="Generated from CLI menu [10]",
    )
    out = export_audit_pdf(pdf_bytes, "audit_report.pdf")
    print(f"PDF generated: {out} ({len(pdf_bytes)} bytes)")
    return 0


def run_interactive_menu(
    dispatcher: Callable[[list[str]], int],
    input_fn: Callable[[str], str] = input,
    open_browser: bool = True,
) -> int:
    while True:
        print()
        print(render_menu())
        choice = input_fn("Select option [0-10]: ").strip()
        if choice == "0":
            print("Goodbye.")
            return 0
        if choice == "10":
            try:
                _export_menu_pdf()
            except Exception as exc:
                print(f"[ERROR] {exc}")
            continue
        args = _DISPATCH_ARGS.get(choice)
        if args is None:
            print("Invalid selection. Enter a number from 0 to 10.")
            continue
        cmd_args = list(args)
        if choice == "9" and not open_browser:
            cmd_args.append("--no-browser")
        rc = dispatcher(cmd_args)
        if rc != 0:
            print(f"[WARN] Command exited with code {rc}.")
