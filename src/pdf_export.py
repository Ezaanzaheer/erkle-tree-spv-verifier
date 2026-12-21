"""Zero-dependency pure-Python PDF 1.4 generator for Merkle Tree & SPV audit reports."""

from __future__ import annotations

import os
import tempfile
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.constants import PROTOCOL_VERSION
from src.exceptions import PersistenceError, ValidationError
from src.merkle_tree import MerkleTree
from src.storage import DEFAULT_DATA_DIR, resolve_safe_path
from src.transaction import Transaction

_PDF_SUFFIXES: frozenset[str] = frozenset({".pdf"})
_PAGE_W = 612
_PAGE_H = 792
_LEFT = 48


def _pdf_escape(text: str) -> str:
    safe = "".join(ch if 32 <= ord(ch) <= 126 else "?" for ch in str(text))
    return safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _wrap_text(text: str, width: int) -> list[str]:
    clean = str(text).strip()
    if not clean:
        return [""]
    out: list[str] = []
    for raw_line in clean.splitlines():
        line = raw_line.strip()
        while len(line) > width:
            split_at = line.rfind(" ", 0, width + 1)
            if split_at <= 0:
                split_at = width
            out.append(line[:split_at].rstrip())
            line = line[split_at:].lstrip()
        out.append(line)
    return out


class _PdfBuilder:
    def __init__(self, title: str, subtitle: str) -> None:
        self._title = title
        self._subtitle = subtitle
        self._pages: list[list[str]] = []
        self._y = _PAGE_H
        self._new_page(first=True)

    def _new_page(self, *, first: bool = False) -> None:
        cmds: list[str] = []
        if first:
            cmds.append(f"0.07 0.11 0.18 rg 0 {_PAGE_H - 72} {_PAGE_W} 72 re f")
            cmds.append("1 1 1 rg")
            cmds.append(f"BT /F2 16 Tf {_LEFT} {_PAGE_H - 34} Td ({_pdf_escape(self._title)}) Tj ET")
            cmds.append("0.75 0.84 0.96 rg")
            cmds.append(f"BT /F1 9 Tf {_LEFT} {_PAGE_H - 54} Td ({_pdf_escape(self._subtitle)}) Tj ET")
            self._y = _PAGE_H - 96
        else:
            cmds.append("0.40 0.46 0.55 rg")
            cmds.append(f"BT /F2 10 Tf {_LEFT} {_PAGE_H - 38} Td ({_pdf_escape(self._title)} - continued) Tj ET")
            cmds.append(f"0.82 0.86 0.90 RG 0.8 w {_LEFT} {_PAGE_H - 46} m {_PAGE_W - _LEFT} {_PAGE_H - 46} l S")
            self._y = _PAGE_H - 68
        self._pages.append(cmds)

    def _ensure_space(self, needed: int) -> None:
        if self._y - needed < 56:
            self._new_page(first=False)

    def heading(self, text: str) -> None:
        self._ensure_space(28)
        self._y -= 6
        self._pages[-1].append("0.07 0.11 0.18 rg")
        self._pages[-1].append(f"BT /F2 12 Tf {_LEFT} {self._y} Td ({_pdf_escape(text)}) Tj ET")
        self._y -= 6
        self._pages[-1].append(f"0.80 0.84 0.90 RG 0.8 w {_LEFT} {self._y} m {_PAGE_W - _LEFT} {self._y} l S")
        self._y -= 14

    def kv(self, label: str, value: str, *, mono: bool = False) -> None:
        font = "/F3" if mono else "/F1"
        size = 9 if mono else 10
        wrapped = _wrap_text(value, 68 if mono else 72)
        self._ensure_space(15 * len(wrapped) + 4)
        for idx, part in enumerate(wrapped):
            if idx == 0:
                self._pages[-1].append("0.20 0.25 0.33 rg")
                self._pages[-1].append(f"BT /F2 10 Tf {_LEFT} {self._y} Td ({_pdf_escape(label + ':')}) Tj ET")
            self._pages[-1].append("0.06 0.09 0.14 rg")
            self._pages[-1].append(f"BT {font} {size} Tf {_LEFT + 115} {self._y} Td ({_pdf_escape(part)}) Tj ET")
            self._y -= 14

    def mono_line(self, text: str, *, bold: bool = False) -> None:
        self._ensure_space(14)
        font = "/F2" if bold else "/F3"
        self._pages[-1].append("0.08 0.11 0.16 rg")
        self._pages[-1].append(f"BT {font} 8.5 Tf {_LEFT} {self._y} Td ({_pdf_escape(text)}) Tj ET")
        self._y -= 13

    def spacer(self, pts: int = 8) -> None:
        self._y -= pts

    def build(self) -> bytes:
        total = len(self._pages)
        for idx, cmds in enumerate(self._pages, start=1):
            footer = f"Merkle Tree & SPV Verifier (v{PROTOCOL_VERSION})   |   Page {idx} of {total}"
            cmds.append("0.45 0.50 0.58 rg")
            cmds.append(f"BT /F1 8.5 Tf {_LEFT} 28 Td ({_pdf_escape(footer)}) Tj ET")

        page_ids = [7 + i * 2 for i in range(total)]
        kids_str = " ".join(f"{pid} 0 R" for pid in page_ids)

        objects: list[tuple[int, bytes]] = [
            (1, b"<< /Type /Catalog /Pages 2 0 R >>\n"),
            (2, f"<< /Type /Pages /Kids [{kids_str}] /Count {total} >>\n".encode("ascii")),
            (3, b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\n"),
            (4, b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\n"),
            (5, b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>\n"),
        ]

        for i, cmds in enumerate(self._pages):
            stream = ("\n".join(cmds) + "\n").encode("ascii")
            content_id = 6 + i * 2
            page_id = 7 + i * 2
            objects.append(
                (content_id, f"<< /Length {len(stream)} >>\nstream\n".encode("ascii") + stream + b"endstream\n")
            )
            objects.append(
                (
                    page_id,
                    (
                        f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {_PAGE_W} {_PAGE_H}] "
                        f"/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> "
                        f"/Contents {content_id} 0 R >>\n"
                    ).encode("ascii"),
                )
            )

        out = bytearray(b"%PDF-1.4\n")
        offsets: list[int] = [0]
        for obj_id, body in objects:
            offsets.append(len(out))
            out.extend(f"{obj_id} 0 obj\n".encode("ascii"))
            out.extend(body)
            out.extend(b"endobj\n")

        xref_pos = len(out)
        out.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
        out.extend(b"0000000000 65535 f \n")
        for off in offsets[1:]:
            out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
        out.extend(
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
        )
        return bytes(out)


def generate_audit_pdf_bytes(
    transactions: Sequence[Transaction],
    *,
    report_title: str = "Merkle Tree & SPV Audit Report",
    auditor: str = "Local Security Console",
    baseline_root: str | None = None,
    notes: str = "",
    extra_checks: Sequence[dict[str, Any]] | None = None,
) -> bytes:
    """Build a valid multi-page PDF 1.4 report over the current transaction ledger."""
    tx_list = list(transactions)
    if not tx_list:
        raise ValidationError("At least one transaction is required to generate a PDF report.")

    tree = MerkleTree(tx_list)
    generated_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    status = "INTACT (Matches Baseline Root)"
    if baseline_root and baseline_root != tree.root:
        status = "TAMPER DETECTED (Root Diverged From Baseline)"

    pdf = _PdfBuilder(
        title=report_title.strip() or "Merkle Tree & SPV Audit Report",
        subtitle=f"Generated: {generated_utc}  |  Protocol v{PROTOCOL_VERSION}  |  SHA-256 (0x00 / 0x01 / 0x02)",
    )

    pdf.heading("1. Cryptographic Summary")
    pdf.kv("Auditor / Operator", auditor.strip() or "Local Security Console")
    pdf.kv("Integrity Status", status)
    pdf.kv("Transaction Count", str(tree.leaf_count))
    pdf.kv("Merkle Tree Depth", str(tree.depth))
    pdf.kv("Current Merkle Root", tree.root, mono=True)
    if baseline_root:
        pdf.kv("Baseline Root", baseline_root, mono=True)
    if notes.strip():
        pdf.kv("Audit Notes", notes.strip())

    pdf.spacer(6)
    pdf.heading("2. Transaction Entries & Leaf Hashes (0x00)")
    pdf.mono_line(f"{'#':>2}  {'TX ID':<12}  {'SENDER -> RECIPIENT':<26}  {'AMOUNT':>8}  {'LEAF HASH (PREFIX)'}", bold=True)
    pdf.mono_line("-" * 82)
    for idx, tx in enumerate(tx_list):
        route = f"{tx.sender} -> {tx.recipient}"
        if len(route) > 26:
            route = route[:23] + "..."
        tx_id = tx.tx_id[:12]
        leaf = tx.compute_hash()
        pdf.mono_line(f"{idx:>2}  {tx_id:<12}  {route:<26}  {tx.amount:>8}  {leaf[:22]}...")

    if extra_checks:
        pdf.spacer(8)
        pdf.heading("3. Security Verification Checks")
        for item in extra_checks:
            name = str(item.get("name", "check"))
            ok = bool(item.get("blocked", item.get("ok", False)))
            detail = str(item.get("detail", ""))
            tag = "PASS" if ok else "FAIL"
            pdf.mono_line(f"[{tag}] {name}: {detail[:60]}")

    return pdf.build()


def export_audit_pdf(
    pdf_bytes: bytes,
    filename: str | Path = "audit_report.pdf",
    *,
    base_dir: Path | str = DEFAULT_DATA_DIR,
) -> Path:
    """Atomically write generated PDF bytes inside base_dir."""
    if not isinstance(pdf_bytes, (bytes, bytearray)) or not pdf_bytes.startswith(b"%PDF-"):
        raise ValidationError("pdf_bytes must be valid PDF content.")
    target = resolve_safe_path(filename, base_dir=base_dir, allowed_suffixes=_PDF_SUFFIXES, must_exist=False)
    tmp_path: Path | None = None
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, raw_tmp = tempfile.mkstemp(dir=target.parent, prefix=".tmp_", suffix=".pdf")
        tmp_path = Path(raw_tmp)
        with os.fdopen(fd, "wb") as handle:
            handle.write(pdf_bytes)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, target)
        tmp_path = None
    except OSError as exc:
        raise PersistenceError(f"Failed to write PDF {target.name!r}: {exc}") from exc
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
    return target
