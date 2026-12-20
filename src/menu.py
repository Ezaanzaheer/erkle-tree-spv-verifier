from __future__ import annotations
import shutil
import os, unittest, webbrowser
from collections.abc import Callable, Sequence
from pathlib import Path
from src.constants import PROTOCOL_VERSION
from src.storage import DEFAULT_DATA_DIR

def _open_in_browser(file_path: Path) -> None:
    try:
        if hasattr(os, "startfile"):
            os.startfile(str(file_path))
        else:
            webbrowser.open(file_path.resolve().as_uri())
    except OSError:
        print(f"Open manually in browser: {file_path}")

def _run_unit_tests() -> int:
    suite = unittest.defaultTestLoader.discover("tests")
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


def _format_banner(version: str) -> str:
    cols = shutil.get_terminal_size((88, 24)).columns
    width = max(54, min(74, cols - 2))
    line = "=" * width
    dash = "-" * width
    title = f"MERKLE TREE & SPV VERIFIER (v{version})".center(width)
    items = [
        "[1] Mine 2-Block Demo Chain & Verify SPV Proof",
        "[2] Visualize Merkle Tree & SPV Path (ASCII)",
        "[3] Run Live Tampering Attack (+1 Amount)",
        "[4] Run 4 Cryptographic Security Attack Demos",
        "[5] Run O(log n) Scaling Benchmarks (16 -> 4,096)",
        "[6] Generate & Open HTML Security Audit Report",
        "[7] Run Full Automated Unit Test Suite",
        "[8] Extended Security Checks & Full-Rebuild Demo",
        "[0] Exit",
    ]
    return "\n" + line + "\n" + title + "\n" + line + "\n  " + "\n  ".join(items) + "\n" + dash

def run_interactive_menu(dispatch: Callable[[Sequence[str]], int], *, input_fn: Callable[[str], str] = input, open_browser: bool = True) -> int:
    demo_chain = DEFAULT_DATA_DIR / "demo_chain.json"
    banner = (
        "\
" + "=" * 70 + f"\
   MERKLE TREE & SPV BLOCKCHAIN VERIFIER  (Protocol v{PROTOCOL_VERSION})\
" + "=" * 70
        + "\
  [1] Mine 2-Block Demo Chain & Verify SPV Proof"
        + "\
  [2] Visualize Merkle Tree & SPV Path (ASCII)"
        + "\
  [3] Run Live Tampering Attack (+1 Amount)"
        + "\
  [4] Run 4 Cryptographic Security Attack Demos"
        + "\
  [5] Run O(log n) Scaling Benchmarks (16 -> 4,096 leaves)"
        + "\
  [6] Generate & Open HTML Security Audit Report"
        + "\
  [7] Run Full Automated Unit Test Suite"
        + "\
  [0] Exit\
" + "-" * 70
    )
    while True:
        print(_format_banner(PROTOCOL_VERSION))
        try:
            choice = input_fn("Select option [0-8]: ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\
Exiting.")
            return 0
        print()
        if choice == "0":
            print("Goodbye.")
            return 0
        if choice == "1":
            dispatch(["demo"])
            dispatch(["verify", "--chain", "demo_chain.json", "--proof", "demo_proof.json", "--block-index", "0"])
        elif choice == "2":
            if demo_chain.exists():
                dispatch(["visualize", "--chain", "demo_chain.json", "--block-index", "0"])
            else:
                dispatch(["visualize", "--tx-count", "5", "--tx-index", "2"])
        elif choice == "3":
            dispatch(["tamper-demo"])
        elif choice == "4":
            dispatch(["security-demos"])
        elif choice == "5":
            dispatch(["benchmark"])
        elif choice == "6":
            rc = dispatch(["report"])
            if rc == 0 and open_browser:
                _open_in_browser(DEFAULT_DATA_DIR / "audit_report.html")
        elif choice == "7":
            _run_unit_tests()
        else:
            print(f"Invalid option: {choice!r}. Enter a number from 0 to 7.")
