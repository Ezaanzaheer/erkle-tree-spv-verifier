"""Performance benchmarks comparing O(log n) Merkle proofs against full leaf lists."""

from __future__ import annotations

import csv
import io
import os
import statistics
import tempfile
import time
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from src.constants import DEFAULT_HASH_ALGO, MAX_FILE_SIZE_BYTES, MAX_TX_PER_BLOCK
from src.exceptions import PersistenceError, ValidationError
from src.hashing import canonical_json_bytes, hash_leaf
from src.merkle_tree import MerkleTree, verify_proof
from src.storage import DEFAULT_DATA_DIR, resolve_safe_path

DEFAULT_BENCHMARK_SIZES: tuple[int, ...] = (16, 64, 256, 1024, 4096)
_CSV_SUFFIXES: frozenset[str] = frozenset({".csv"})
_CSV_HEADERS: tuple[str, ...] = (
    "leaf_count",
    "tree_depth",
    "build_ms",
    "proof_gen_us",
    "verify_us",
    "proof_steps",
    "proof_bytes",
    "full_leaves_bytes",
    "savings_pct",
)


@dataclass(frozen=True)
class BenchmarkRow:
    """Single timing and payload-size measurement for one tree cardinality."""

    leaf_count: int
    tree_depth: int
    build_ms: float
    proof_gen_us: float
    verify_us: float
    proof_steps: int
    proof_bytes: int
    full_leaves_bytes: int
    savings_pct: float

    def to_csv_row(self) -> tuple[object, ...]:
        """Return fields ordered to match _CSV_HEADERS."""
        return (
            self.leaf_count,
            self.tree_depth,
            f"{self.build_ms:.3f}",
            f"{self.proof_gen_us:.2f}",
            f"{self.verify_us:.2f}",
            self.proof_steps,
            self.proof_bytes,
            self.full_leaves_bytes,
            f"{self.savings_pct:.2f}",
        )


def run_benchmarks(
    leaf_counts: Sequence[int] = DEFAULT_BENCHMARK_SIZES,
    *,
    iterations: int = 50,
    algo: str = DEFAULT_HASH_ALGO,
) -> tuple[BenchmarkRow, ...]:
    """Measure build, proof-generation, verification latency, and proof payload savings."""
    if isinstance(leaf_counts, (str, bytes)) or not isinstance(leaf_counts, Sequence) or not leaf_counts:
        raise ValidationError("leaf_counts must be a non-empty sequence of integers.")
    if isinstance(iterations, bool) or not isinstance(iterations, int) or not (1 <= iterations <= 10_000):
        raise ValidationError("iterations must be an integer between 1 and 10000.")

    validated_counts: list[int] = []
    for n in leaf_counts:
        if isinstance(n, bool) or not isinstance(n, int):
            raise ValidationError("All leaf_counts entries must be integers.")
        if n < 1 or n > MAX_TX_PER_BLOCK:
            raise ValidationError(f"leaf_count {n} must be between 1 and {MAX_TX_PER_BLOCK}.")
        validated_counts.append(n)

    results: list[BenchmarkRow] = []
    for n in validated_counts:
        leaves = [hash_leaf(f"bench-tx-{idx}".encode("utf-8"), algo=algo) for idx in range(n)]

        target_index = n // 2
        tree = MerkleTree.from_leaf_hashes(leaves, algo=algo)
        proof = tree.get_proof(target_index)
        if not verify_proof(proof, tree.root, leaf_hash=leaves[target_index]):
            raise RuntimeError(f"Benchmark verification failed unexpectedly for n={n}.")

        build_samples: list[float] = []
        proof_samples: list[float] = []
        verify_samples: list[float] = []
        for _ in range(5):
            t0 = time.perf_counter()
            tree = MerkleTree.from_leaf_hashes(leaves, algo=algo)
            build_samples.append((time.perf_counter() - t0) * 1_000.0)
            t1 = time.perf_counter()
            for _ in range(iterations):
                proof = tree.get_proof(target_index)
            proof_samples.append(((time.perf_counter() - t1) / iterations) * 1_000_000.0)
            t2 = time.perf_counter()
            for _ in range(iterations):
                if not verify_proof(proof, tree.root, leaf_hash=leaves[target_index]):
                    raise RuntimeError(f"Benchmark verification failed unexpectedly for n={n}.")
            verify_samples.append(((time.perf_counter() - t2) / iterations) * 1_000_000.0)
        build_ms = statistics.median(build_samples)
        proof_gen_us = statistics.median(proof_samples)
        verify_us = statistics.median(verify_samples)

        proof_bytes = len(canonical_json_bytes(proof.to_dict()))
        full_leaves_bytes = len(canonical_json_bytes(leaves))
        savings_pct = (
            ((full_leaves_bytes - proof_bytes) / full_leaves_bytes) * 100.0
            if full_leaves_bytes > 0
            else 0.0
        )

        results.append(
            BenchmarkRow(
                leaf_count=n,
                tree_depth=tree.depth,
                build_ms=build_ms,
                proof_gen_us=proof_gen_us,
                verify_us=verify_us,
                proof_steps=len(proof.steps),
                proof_bytes=proof_bytes,
                full_leaves_bytes=full_leaves_bytes,
                savings_pct=savings_pct,
            )
        )

    return tuple(results)


def export_benchmarks_csv(
    rows: Sequence[BenchmarkRow],
    filename: str | Path = "sample_benchmark.csv",
    *,
    base_dir: Path | str = DEFAULT_DATA_DIR,
) -> Path:
    """Atomically export benchmark results to a validated CSV path inside base_dir."""
    if isinstance(rows, (str, bytes)) or not isinstance(rows, Sequence) or not rows:
        raise ValidationError("rows must be a non-empty sequence of BenchmarkRow instances.")
    if not all(isinstance(row, BenchmarkRow) for row in rows):
        raise ValidationError("All items in rows must be BenchmarkRow instances.")

    target = resolve_safe_path(
        filename,
        base_dir=base_dir,
        allowed_suffixes=_CSV_SUFFIXES,
        must_exist=False,
    )

    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(_CSV_HEADERS)
    for row in rows:
        writer.writerow(row.to_csv_row())

    payload = buffer.getvalue().encode("utf-8")
    if len(payload) > MAX_FILE_SIZE_BYTES:
        raise PersistenceError(
            f"CSV payload ({len(payload)} bytes) exceeds limit of {MAX_FILE_SIZE_BYTES} bytes."
        )

    tmp_path: Path | None = None
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, raw_tmp = tempfile.mkstemp(dir=target.parent, prefix=".tmp_", suffix=".csv")
        tmp_path = Path(raw_tmp)
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, target)
        tmp_path = None
    except OSError as exc:
        raise PersistenceError(f"Failed to write CSV file {target.name!r}: {exc}") from exc
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass

    return target